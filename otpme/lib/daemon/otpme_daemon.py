# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import signal
import importlib
import setproctitle
# python3.
try:
    from imp import reload
except Exception:
    try:
        from importlib import reload
    except Exception:
        pass

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import log
from otpme.lib import cache
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import multiprocessing
from otpme.lib.preload import preload_modules
from otpme.lib.socket.listen import ListenSocket
from otpme.lib.multiprocessing import drop_privileges
from otpme.lib.classes.conn_handler import ConnHandler
from otpme.lib.socket.handler import SocketProtoHandler

from otpme.lib.exceptions import *

class OTPmeDaemon(object):
    """ Init generic OTPmeDaemon """
    def __init__(self, name, user, group, **kwargs):
        # Set our name.
        self.name = name
        self.full_name = f"{config.my_name.lower()}-{self.name}"
        # Set user we should run as.
        self.user = user
        self.group = group
        # Interprocess communication.
        self.comm_handler = None
        # Will hold our listen addresses.
        self.listen_sockets = []
        # Handle new connections in process.
        self.conn_handling = "multiprocessing"
        # Will hold our cert and private key.
        self.cert = None
        self.key = None
        # Will hold CA cert chain and CRLs.
        self.ca_data = None
        # Our PID.
        self.pid = None
        # Our status file.
        self.status_file = config.get_daemon_status_file(self.name)
        self.should_run = True
        # Get logger.
        self.logger = config.logger
        # Will hold all sockets of this daemon.
        self.sockets = {}
        # Will hold the default connection handler.
        self.conn_handler = None
        # Pre-fork worker count (0 = legacy fork-per-connection).
        self.worker_count = 0
        # Upper bound the pool may grow to while all workers are busy.
        # Anything at or below worker_count keeps the pool fixed.
        self.max_worker_count = 0
        # Connections one worker may take on top of the one it handles
        # itself, each in a thread. 0 keeps a worker on the connection
        # it accepted, which is what every daemon but authd does.
        self.worker_threads = 0

    def signal_handler(self, _signal, frame):
        """ Handle signals """
        if _signal != 15:
            return
        # Do nothing for signals to child processes (connection, jobs...).
        if os.getpid() != self.pid:
            return True
        self.close()
        os._exit(0)

    def get_max_conn(self, parameter):
        """ Get max connections by config parameter. """
        max_conn = 128
        own_host = backend.get_object(uuid=config.uuid)
        if not own_host:
            return max_conn
        _max_conn = own_host.get_config_parameter(parameter)
        if not _max_conn:
            return max_conn
        return _max_conn

    def load_max_decompressed_size(self):
        """ Override the in-memory decompression cap from the host/site
        config parameter, if set. Best-effort: on any failure the built-in
        config.max_decompressed_size default stays in effect. This runs
        before connection workers are forked so they inherit the value. """
        try:
            own_host = backend.get_object(uuid=config.uuid)
            if not own_host:
                return
            value = own_host.get_config_parameter("max_decompressed_size")
            if not value:
                return
            from otpme.lib.humanize import units
            config.max_decompressed_size = units.size2int(value)
        except Exception as e:
            log_msg = _("Failed to load max_decompressed_size from config: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)

    def get_config_parameter(self, config_object, parameter):
        """ Resolve a config parameter, falling back to its default.

        OTPmeObject.get_config_parameter() walks the object hierarchy
        for a value somebody set and returns None when nobody did -- it
        does not know about the registered default.

        Site.add() writes every registered parameter's default into the
        site, so a site carries the defaults from the day it was made.
        A parameter registered later is in no existing site, and raising
        a registered default does not reach one either. This fallback is
        what those get their value from.
        """
        value = config_object.get_config_parameter(parameter)
        if value is not None:
            return value
        try:
            return config.get_config_parameter(parameter)['default']
        except (NotRegistered, KeyError):
            return None

    def load_socket_backlog(self):
        """ Override the listen backlog from the host/site config parameter.

        Best-effort: on any failure the built-in default stays. Has to
        run before the sockets are built, which happens in _run().
        """
        try:
            own_host = backend.get_object(uuid=config.uuid)
            if not own_host:
                return
            value = own_host.get_config_parameter("socket_backlog")
            if not value:
                return
            config.socket_backlog = int(value)
        except Exception as e:
            log_msg = _("Failed to load socket_backlog from config: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)

    def load_idle_timeout(self):
        """ Override our idle timeout from the host/site config parameter.

        Generic on purpose: every daemon looks for its own
        "<name>_idle_timeout", so giving one of the others a timeout is
        a matter of registering the parameter (see site.py). Only authd
        has one so far -- its connections are one request long, which
        the others are not all known to be. Best-effort: on any failure
        the built-in default stays. Runs before the workers are forked,
        so they inherit the value.
        """
        parameter = f"{self.name}_idle_timeout"
        try:
            config.get_config_parameter(parameter)
        except NotRegistered:
            return
        try:
            own_host = backend.get_object(uuid=config.uuid)
            if not own_host:
                return
            value = own_host.get_config_parameter(parameter)
            if value is None:
                return
            config.daemon_idle_timeout[self.name] = int(value)
            log_msg = _("Idle timeout: {value}s ({parameter})", log=True)[1]
            log_msg = log_msg.format(value=int(value), parameter=parameter)
            self.logger.info(log_msg)
        except Exception as e:
            log_msg = _("Failed to load {parameter} from config: {error}", log=True)[1]
            log_msg = log_msg.format(parameter=parameter, error=e)
            self.logger.warning(log_msg)

    def _send_local_daemon_msg(self, command, data=None, timeout=1):
        """ Send command to daemon itself. """
        try:
            self.comm_handler.send(recipient=self.name,
                                    command=command,
                                    data=data, timeout=timeout)
        except Exception as e:
            msg = _("Failed to send local daemon message: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        return

    def _handle_daemon_command(self, sender, command, data=None, timeout=1):
        """ Handle commands from protocol handler. """
        if command == "ping":
            self.comm_handler.send("controld", command="pong", timeout=timeout)
            return

        if command == "reload":
            msg = _("Received reload command.")
            self.__reload()
            raise DaemonReload(msg)

        if command == "quit":
            msg = _("Received quit command.")
            raise DaemonQuit(msg)

        msg = _("Received unknown daemon command: {command}")
        msg = msg.format(command=command)
        raise UnknownCommand(msg)

    def __reload(self):
        """ Daemon reload. """
        # Clear caches.
        try:
            cache.flush(quiet=False)
        except Exception as e:
            log_msg = _("Failed to flush caches on 'reload' command: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg, exc_info=True)
        try:
            cache.clear(quiet=False)
        except Exception as e:
            log_msg = _("Failed to clear caches on 'reload' command: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg, exc_info=True)

    def _preload_modules(self):
        """ Preload modules """
        if config.debug_level("module_loading") > 0:
            log_msg = _("Preloading modules...", log=True)[1]
            self.logger.debug(log_msg)
        count = 0
        for m in preload_modules:
            try:
                importlib.import_module(m)
                count += 1
            except ImportError as e:
                # Optional role-specific dependency not installed
                # (e.g. ldaptor/Twisted on a pure host install).
                if config.host_type != "host":
                    log_msg = _("Skipping preload of {module}: {error}", log=True)[1]
                    log_msg = log_msg.format(module=m, error=e)
                    self.logger.warning(log_msg)
            except Exception as e:
                log_msg = _("Failed to preload module: {module}: {error}", log=True)[1]
                log_msg = log_msg.format(module=m, error=e)
                self.logger.critical(log_msg, exc_info=True)
        if config.debug_level("module_loading") > 0:
            log_msg = _("Preloaded {count} modules...", log=True)[1]
            log_msg = log_msg.format(count=count)
            self.logger.debug(log_msg)

        if config.debug_level("module_loading") > 0:
            log_msg = _("Loading token modules...", log=True)[1]
            self.logger.debug(log_msg)
        # Preload token modules.
        from otpme.lib.token import utils
        try:
            utils.load_token_modules()
        except Exception as e:
            log_msg = _("Failed to preload token modules: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        if config.debug_level("module_loading") > 0:
            log_msg = _("Loading resolver modules...", log=True)[1]
            self.logger.debug(log_msg)
        # Preload resolver modules.
        from otpme.lib.resolver import utils
        try:
            utils.load_resolver_modules()
        except Exception as e:
            log_msg = _("Failed to preload resolver modules: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        if config.debug_level("module_loading") > 0:
            log_msg = _("Loading policy modules...", log=True)[1]
            self.logger.debug(log_msg)
        # Preload policy modules.
        from otpme.lib.policy import utils
        try:
            utils.load_policy_modules()
        except Exception as e:
            log_msg = _("Failed to preload policy modules: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        if config.debug_level("module_loading") > 0:
            log_msg = _("Loading protocol modules...", log=True)[1]
            self.logger.debug(log_msg)
        # Preload protocol modules.
        from otpme.lib.protocols import utils
        try:
            utils.load_protocol_modules()
        except Exception as e:
            log_msg = _("Failed to preload protocol modules: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        # Workaround to prevent problem with ldap3 module because twisted (used
        # by ldaptor) replaces the standard socket module.
        import socket
        reload(socket)

        from otpme.lib.extensions import utils
        utils.load_schemas()

    def configure(self):
        """ Make sure we are configured correctly. """
        # Enable file logging when going to background.
        if config.daemonize:
            config.file_logging = True
        if not config.debug_enabled:
            config.file_logging = True

        # Reload config to re-configure logger etc.
        try:
            config.reload(configure_logger=True)
        except Exception as e:
            log_msg = _("Failed to reload config: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        if self.name not in config.default_listen_ports:
            log_msg = _("No listen port configured for {name}", log=True)[1]
            log_msg = log_msg.format(name=self.full_name)
            self.logger.info(log_msg)
            return

        restart = False

        # Get listen port from config.
        try:
            listen_port = config.default_listen_ports[self.name]
        except Exception:
            msg = _("Unable to get listen port from config: {name}")
            msg = msg.format(name=self.name)
            raise OTPmeException(msg) from None
        # Get listen addresses from config.
        from otpme.lib import net
        if config.site_address in ("127.0.0.1", "::1"):
            c_listen_sockets = [net.format_host_port(config.site_address, listen_port)]
        else:
            try:
                c_listen_sockets = list(config.listen_sockets[self.name])
            except Exception:
                # Default: dual-stack wildcard via IPv6.
                c_listen_sockets = [f"[::]:{listen_port}"]

        # Cert, key and CA data no longer ask for a restart. The listen
        # sockets build a new SSL context between two connections, so
        # the new material reaches the next client without anybody being
        # dropped, see ListenSocket.check_ssl_reload().
        ssl_data_changed = False

        if self.cert:
            if self.cert != config.host_data['cert']:
                log_msg = _("Certificate changed.", log=True)[1]
                self.logger.info(log_msg)
                ssl_data_changed = True
        self.cert = config.host_data['cert']

        if self.key:
            if self.key != config.host_data['key']:
                log_msg = _("Private key changed.", log=True)[1]
                self.logger.info(log_msg)
                ssl_data_changed = True
        self.key = config.host_data['key']

        if self.ca_data:
            if self.ca_data != config.host_data['ca_data']:
                log_msg = _("CA certificate chain or CRLs changed.", log=True)[1]
                self.logger.info(log_msg)
                ssl_data_changed = True
        self.ca_data = config.host_data['ca_data']

        if ssl_data_changed:
            self.reload_ssl()

        if config.host_data['type'] == "node":
            result = backend.search(object_type="site",
                                    attribute="name",
                                    value=config.site,
                                    realm=config.realm,
                                    return_type="instance")
            site = result[0]
            site_listen_socket = net.format_host_port(site.address, listen_port)
            # A wildcard listen (v4 or dual-stack v6) already covers the
            # site/floating IP -- no need to add a separate listener.
            wildcard_prefixes = ("0.0.0.0:", "[::]:", "[0:0:0:0:0:0:0:0]:")
            found_listen_on_any = any(
                x.startswith(wildcard_prefixes) for x in c_listen_sockets
            )
            if not found_listen_on_any:
                if site_listen_socket not in c_listen_sockets:
                    c_listen_sockets.append(site_listen_socket)

        if self.listen_sockets:
            for socket_uri in c_listen_sockets:
                if socket_uri in self.listen_sockets:
                    continue
                log_msg = _("Listen address changed.", log=True)[1]
                self.logger.info(log_msg)
                restart = True
                break

        self.listen_sockets = c_listen_sockets

        if restart:
            log_msg = _("Configuration changed. Going down for reload.", log=True)[1]
            self.logger.info(log_msg)
            # Inform controld that we need a restart to reload our config.
            self.comm_handler.send(recipient="controld",
                                command="reload_shutdown",
                                timeout=1)
        return restart

    def set_connection_handler(self, handler_args=None):
        """ Set default connection handler. """
        # Get handler to receive messages from  connection processes.
        if handler_args is None:
            handler_args = {}
        child_name = f"{self.name}-connection"
        comm_handler = self.comm_handler.get_child(child_name)
        handler_args['comm_handler'] = comm_handler
        # Create handler for the new socket.
        self.conn_handler = ConnHandler(name=self.name,
                                        protocols=self.protocols,
                                        **handler_args)

    def setup_sockets(self, use_ssl=True, ssl_verify_client=True):
        """ Setup sockets. """
        from otpme.lib import net
        for x in self.listen_sockets:
            # Format is "address:port"; for IPv6 the address must be
            # bracketed: "[::1]:8080".
            if x.startswith("["):
                end = x.find("]")
                address = x[1:end]
                port = x[end+2:]
            else:
                address, port = x.rsplit(":", 1)
            # Set listen socket URI.
            socket_uri = net.format_socket_uri("tcp", address, port)
            # Add sync socket.
            self.add_socket(socket_uri,
                            handler=self.conn_handler,
                            banner=self.socket_banner,
                            user=self.user,
                            group=self.group,
                            use_ssl=use_ssl,
                            ssl_cert=self.cert,
                            ssl_key=self.key,
                            ssl_ca_data=self.ca_data,
                            ssl_verify_client=ssl_verify_client,
                            max_conn=self.max_conn,
                            worker_count=self.worker_count,
                            max_worker_count=self.max_worker_count,
                            worker_threads=self.worker_threads)

    def listen(self):
        """ Start listening on sockets. """
        for s in self.sockets:
            try:
                s.listen()
            except Exception as e:
                log_msg = _("Unable to listen on socket: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)

    def default_startup(self, use_ssl=True, ssl_verify_client=True,
        handler_args=None, dont_drop_privileges=False, listen=True):
        """ Do default daemon startup stuff. """
        if handler_args is None:
            handler_args = {}
        if listen:
            # Set connection handler.
            try:
                self.set_connection_handler(handler_args=handler_args)
            except Exception as e:
                log_msg = _("Failed to set connection handler: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
            # Setup sockets.
            try:
                self.setup_sockets(use_ssl=use_ssl, ssl_verify_client=ssl_verify_client)
            except Exception as e:
                log_msg = _("Failed to setup sockets: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
        # We can drop privileges AFTER sockets are created. This is needed when
        # listening to well known ports (<1024), which requires root privileges.
        if not dont_drop_privileges:
            try:
                self.drop_privileges()
            except Exception as e:
                log_msg = _("Failed to drop privileges: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
        if listen:
            # Start listening on sockets.
            try:
                self.listen()
            except Exception as e:
                log_msg = _("Failed to listen on sockets: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
        # Some logging.
        log_msg = _("{full_name} started", log=True)[1]
        log_msg = log_msg.format(full_name=self.full_name)
        self.logger.info(log_msg)
        # Notify controld that we are ready.
        try:
            self.comm_handler.send(recipient="controld", command="ready", timeout=1)
        except Exception as e:
            log_msg = _("Failed to notify controld about daemon startup: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

    def drop_privileges(self):
        """ Drop privileges. """
        drop_privileges(self.user, self.group)

    def run(self, comm_handler, **kwargs):
        """ Run daemon. """
        # Handle multiprocessing stuff.
        multiprocessing.atfork(quiet=True)
        # Set daemon name.
        config.daemon_name = self.name
        # Set queue for parent daemon communication.
        self.comm_handler = comm_handler
        # Override singal handler.
        signal.signal(signal.SIGTERM, self.signal_handler)
        signal.signal(signal.SIGINT, self.signal_handler)
        # Set daemon status.
        config.daemon_status = "running"
        # Our PID.
        self.pid = os.getpid()
        # Update logger with new PID and daemon name.
        log_banner = f"{self.full_name}:"
        # Setup logger.
        self.logger = log.setup_logger(banner=log_banner, pid=self.pid)
        # Set process title.
        try:
            setproctitle.setproctitle(self.full_name)
        except Exception as e:
            log_msg = _("Failed to set proctitle: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        # Preload some other modules.
        try:
            self._preload_modules()
        except Exception as e:
            log_msg = _("Failed to preload modules: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        # Load the decompression cap from site/host config (best-effort)
        # before connection workers fork, so they inherit the value.
        self.load_max_decompressed_size()
        # Same for the listen backlog, which the sockets are built with
        # in _run() below.
        self.load_socket_backlog()
        # Same for the idle timeout: the connection handler reads it
        # when a worker takes a connection, so it has to be in place
        # before they fork.
        self.load_idle_timeout()
        # All modules are loaded and nothing is forked yet: from here on
        # our listeners, workers and connection handlers share this
        # memory with us.
        multiprocessing.freeze_objects()
        # Run child class method.
        try:
            self._run(**kwargs)
        finally:
            self.close()
        os._exit(0)

    def add_socket(self, socket_uri, handler, **kwargs):
        """ Add new socket. """
        # Create new listen socket instance.
        new_socket  = ListenSocket(name=self.name,
                                socket_uri=socket_uri,
                                connection_handler=handler,
                                socket_handler=SocketProtoHandler,
                                conn_handling=self.conn_handling,
                                **kwargs)
        # Append new socket to list of daemon sockets.
        try:
            socket_data = self.sockets[new_socket]
        except Exception:
            socket_data = {}
        self.sockets[new_socket] = socket_data
        # Return new socket.
        return new_socket

    def reload_ssl(self):
        """ Let our listen sockets pick up new cert, key and CA data.

        We do no accepting ourselves, so this only marks the material as
        changed. The listen process and, where there is a worker pool,
        every worker builds its own context from it between two
        connections.
        """
        for sock in self.sockets:
            try:
                sock.reload_ssl()
            except Exception as e:
                log_msg = _("Failed to reload SSL data of socket '{socket}': {error}", log=True)[1]
                log_msg = log_msg.format(socket=sock.socket_uri, error=e)
                self.logger.critical(log_msg, exc_info=True)
                continue
            log_msg = _("Reloading SSL data of socket: {socket}", log=True)[1]
            log_msg = log_msg.format(socket=sock.socket_uri)
            self.logger.info(log_msg)

    def close_sockets(self):
        """ Close listen sockets. """
        for sock in self.sockets:
            sock.close()

    def cleanup(self):
        """ Should be overridden in child class. """
        pass

    def close(self):
        """ End daemon. """
        self.should_run = False
        # Close all connections.
        self.close_sockets()
        # Cleanup locks etc.
        multiprocessing.cleanup()
        # Run child class cleanup.
        self.cleanup()
        #log_msg = _("Notifying controld that we got down.", log=True)[1]
        #self.logger.info(log_msg)
        ## Confirm shutdown.
        #self.comm_handler.send(recipient="controld", command="down", timeout=1)
        self.comm_handler.close()
        try:
            os.remove(self.status_file)
        except Exception:
            pass

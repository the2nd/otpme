# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import sys
import time
import signal
import setproctitle

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import log
from otpme.lib import net
from otpme.lib import host
from otpme.lib import stuff
from otpme.lib import cache
from otpme.lib import config
from otpme.lib import init_otpme
from otpme.lib import multiprocessing
#from otpme.lib.stuff import add_decorators
from otpme.lib.messages import error_message
from otpme.lib.register import register_modules

from otpme.lib.daemon.unix_daemon import UnixDaemon
#from otpme.lib.multiprocessing import handle_exit

from otpme.lib.exceptions import *

REGISTER_BEFORE = []
REGISTER_AFTER = []

CONTROLD_QUEUE_NAME = "otpme-controld-commq"

# The daemons of a node, in the order we start them.
NODE_DAEMONS = (
            'hostd',
            'mgmtd',
            'joind',
            'scriptd',
            'syncd',
            'authd',
            'ssod',
            'clusterd',
            'httpd',
            'fsd',
            'backupd',
            'confd',
            )
# The daemons of a host. httpd and backupd come after them where
# SSO_SERVER and BACKUP_SERVER are set.
HOST_DAEMONS = ('hostd', 'confd')
# Started and stopped by clusterd when the cluster is ready and when
# this node takes or gives up the master role. Not on the lists above,
# so configure() must not take a running one for one we no longer want.
ON_DEMAND_DAEMONS = ('ldapd', 'idled', 'racd', 'restd')
# Every daemon we know, for "otpme-controld restart|reload <daemon>".
KNOWN_DAEMONS = NODE_DAEMONS + ON_DEMAND_DAEMONS

# Seconds a child daemon gets to shut down on its own before we take it
# down ourselves. In seconds, and measured as such: this used to be a
# count of 1ms sleeps, which reads like a timeout without being one --
# the is_alive() call in the loop adds to every round of it.
#
# It has to cover the slowest orderly shutdown any of our daemons does.
# That is httpd, which stops up to two gunicorns and gives each of them
# a window of its own (see GUNICORN_STOP_TIMEOUT in httpd.py). Cut it
# short and the daemon dies mid-shutdown with its gunicorn orphaned --
# which is how a shutdown ends up looking like a hang.
DAEMON_TERMINATE_WAIT = 30
# How long a daemon that ignored SIGTERM gets after the SIGKILL.
DAEMON_KILL_WAIT = 5
# How long we wait for the daemon handler process to finish the
# shutdown, see signal_handler(). It stops every child daemon in there,
# so this has to cover all of them: DAEMON_TERMINATE_WAIT plus
# DAEMON_KILL_WAIT for each, with room for the index and cache it stops
# afterwards.
DAEMON_HANDLER_CLEANUP_WAIT = 300

def register():
    """ Register daemon stuff. """
    # Register daemon status stuff.
    def get_daemon_status_file(self, daemon_name):
        status_file_name = f"otpme-{daemon_name}.status"
        status_file = os.path.join(self.pidfile_dir, status_file_name)
        return status_file
    def read_daemon_status(self, daemon_name):
        """ Get daemon status from status file. """
        import json
        from otpme.lib import filetools
        status_file = self.get_daemon_status_file(daemon_name)
        try:
            status_data = filetools.read_file(status_file)
        except Exception as e:
            msg = _("Failed to load daemon status: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        try:
            status_data = json.loads(status_data)
        except Exception as e:
            msg = _("Failed to decode daemon status: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        return status_data
    def write_daemon_status(self, daemon_name, status_data):
        """ Write daemon status to status file. """
        import json
        from otpme.lib import filetools
        status_file = self.get_daemon_status_file(daemon_name)
        try:
            status_data = json.dumps(status_data, sort_keys=True, indent=4)
        except Exception as e:
            msg = _("Failed to encode daemon status: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        try:
            filetools.create_file(status_file, status_data)
        except Exception as e:
            msg = _("Failed to write daemon status: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
    def daemon_status_getter(self):
        """ Daemon status. """
        if self.daemon_name is None:
            msg = _("config.daemon_name not set.")
            raise OTPmeException(msg)
        status_data = self.read_daemon_status(self.daemon_name)
        try:
            _status = status_data['status']
        except Exception:
            _status = None
        return _status
    def daemon_status_setter(self, new_status):
        if self.daemon_name is None:
            msg = _("config.daemon_name not set.")
            raise OTPmeException(msg)
        status_data = {}
        status_data['pid'] = os.getpid()
        status_data['status'] = new_status
        self.write_daemon_status(self.daemon_name, status_data)
    config.register_method("get_daemon_status_file", get_daemon_status_file)
    config.register_method("read_daemon_status", read_daemon_status)
    config.register_method("write_daemon_status", write_daemon_status)
    config.register_property(name="daemon_status",
                            getx=daemon_status_getter,
                            setx=daemon_status_setter)
    def pid_getter(self):
        """ Get daemon PID from status file. """
        if config.daemon_name is None:
            msg = _("config.daemon_name not set.")
            raise OTPmeException(msg)
        status_data = self.read_daemon_status(config.daemon_name)
        try:
            _pid = status_data['pid']
        except Exception:
            _pid = None
        return _pid
    config.register_property(name="daemon_pid", getx=pid_getter)
    # Register daemon shutdown status property.
    def daemon_shutdown_getter(self):
        try:
            return config._daemon_shutdown.value
        except AttributeError:
            return False
    def daemon_shutdown_setter(self, new_status):
        config._daemon_shutdown.value = new_status
    config.register_property(name="daemon_shutdown",
                            getx=daemon_shutdown_getter,
                            setx=daemon_shutdown_setter)
    config.register_config_var("_daemon_shutdown", None, False)
    # Register cluster quorum property.
    def cluster_quorum_getter(self):
        try:
            return config._cluster_quorum.value
        except AttributeError:
            return False
    def cluster_quorum_setter(self, new_status):
        config._cluster_quorum.value = new_status
    config.register_property(name="cluster_quorum",
                            getx=cluster_quorum_getter,
                            setx=cluster_quorum_setter)
    config.register_config_var("_cluster_quorum", None, False)
    # Register cluster status property.
    def cluster_status_getter(self):
        try:
            return config._cluster_status.value
        except AttributeError:
            return False
    def cluster_status_setter(self, new_status):
        config._cluster_status.value = new_status
    config.register_property(name="cluster_status",
                            getx=cluster_status_getter,
                            setx=cluster_status_setter)
    config.register_config_var("_cluster_status", None, False)
    # Register cluster floating IP property.
    def cluster_ip_getter(self):
        try:
            value = config._cluster_ip.value
            return value
        except AttributeError:
            return False
    def cluster_ip_setter(self, new_status):
        config._cluster_ip.value = new_status
    config.register_property(name="cluster_ip",
                            getx=cluster_ip_getter,
                            setx=cluster_ip_setter)
    config.register_config_var("_cluster_ip", None, False)
    # Register cluster vote participation property.
    def cluster_vote_participation_getter(self):
        try:
            return config._cluster_vote_participation.value
        except AttributeError:
            return False
    def cluster_vote_participation_setter(self, new_status):
        config._cluster_vote_participation.value = new_status
    config.register_property(name="cluster_vote_participation",
                            getx=cluster_vote_participation_getter,
                            setx=cluster_vote_participation_setter)
    config.register_config_var("_cluster_vote_participation", None, False)
    # Register master failover property.
    def master_failover_getter(self):
        try:
            return config._master_failover.value
        except AttributeError:
            return False
    def master_failover_setter(self, new_status):
        config._master_failover.value = new_status
    config.register_property(name="master_failover",
                            getx=master_failover_getter,
                            setx=master_failover_setter)
    config.register_config_var("_master_failover", None, False)
    # Register service shutdown property.
    def service_shutdown_getter(self):
        try:
            return config._service_shutdown.value
        except AttributeError:
            return False
    def service_shutdown_setter(self, new_status):
        config._service_shutdown.value = new_status
    config.register_property(name="service_shutdown",
                            getx=service_shutdown_getter,
                            setx=service_shutdown_setter)
    config.register_config_var("_service_shutdown", None, False)
    # Register one node setup property.
    def one_node_setup_getter(self):
        try:
            return config._one_node_setup.value
        except AttributeError:
            return False
    def one_node_setup_setter(self, new_status):
        config._one_node_setup.value = new_status
    config.register_property(name="one_node_setup",
                            getx=one_node_setup_getter,
                            setx=one_node_setup_setter)
    config.register_config_var("_one_node_setup", None, False)
    # Register two node setup property.
    def two_node_setup_getter(self):
        try:
            return config._two_node_setup.value
        except AttributeError:
            return False
    def two_node_setup_setter(self, new_status):
        config._two_node_setup.value = new_status
    config.register_property(name="two_node_setup",
                            getx=two_node_setup_getter,
                            setx=two_node_setup_setter)
    config.register_config_var("_two_node_setup", None, False)
    # Register site init property.
    def site_init_getter(self):
        if config.daemon_mode:
            try:
                return config._site_init.value
            except AttributeError:
                return False
        else:
            return config._site_init
    def site_init_setter(self, new_status):
        if config.daemon_mode:
            try:
                config._site_init.value = new_status
            except AttributeError:
                return
        else:
            config._site_init = new_status
    config.register_property(name="site_init",
                            getx=site_init_getter,
                            setx=site_init_setter)
    config.register_config_var("_site_init", None, False)
    # Register sync status stuff.
    def sync_status_getter(self):
        from otpme.lib.multiprocessing import sync_status
        return sync_status
    config.register_property(name="sync_status", getx=sync_status_getter)
    multiprocessing.register_shared_dict("sync_status", clear=True)
    # Auto disable times for hostd.
    multiprocessing.register_shared_dict("auto_disable_times")
    # Auto delete times for hostd.
    multiprocessing.register_shared_dict("auto_delete_times")

def controld_running():
    """ Whether otpme-controld runs, asked without changing anything.

    Not pidfile.is_running(): a daemon in the foreground writes its
    pidfile without the lock (UnixDaemon.start(), no daemonize), so it
    counted as gone, and is_running() removes such a file as left over.
    Senders in clusterd took controld for down and deleted its pidfile
    (2026-11-27). A pidfile nobody holds counts when its PID lives and
    is an otpme-controld.
    """
    from otpme.lib import pidfile
    pid, working = pidfile.read_pidfile(config.controld_pidfile)
    if working:
        return True
    if not pid:
        # No pidfile: gone, or removed under a running controld (see
        # above). Its process says which.
        return bool(stuff.get_pid_by_name("otpme-controld"))
    if not stuff.check_pid(pid):
        return False
    proc_name = stuff.get_pid_name(pid)
    if not proc_name:
        return False
    return proc_name.startswith("otpme-controld")

def send_daemon_command(daemon, command):
    # Nobody reads the queue while controld is down. It filled up, and
    # the next send waited for ever: a join hung on the FreeRADIUS
    # reload after it added the objects of its site (2026-11-27).
    if not controld_running():
        msg = _("otpme-controld is not running.")
        raise NotRunning(msg)
    comm_queue = multiprocessing.InterProcessQueue(CONTROLD_QUEUE_NAME)
    comm_handler = comm_queue.get_handler("cli")
    comm_handler.send(recipient="controld",
                    command=command,
                    data={'daemon':daemon})

class ControlDaemon(UnixDaemon):
    """
    ControlDaemon that will start/stop other daemons with lower privilege level.
    """
    def __init__(self, *args, **kwargs):
        # Set daemon name.
        self.name = "controld"
        self.comm_id = "controld-master"
        self.child_comm_id = "controld"
        # Set full name.
        self.full_name = f"{config.my_name.lower()}-{self.name}"
        # Indicates that there is an ongoing config reload.
        self.loading = False
        # Indicates that our signal handler already started the
        # shutdown, so a second signal does not run it again.
        self.shutdown_started = False
        # Will hold site address if we are site master.
        self.floating_address = None
        # Will hold daemon names we have to handle and their start order.
        self.daemons = []
        # List that will hold all childs daemons.
        self.childs = {}
        # Set own PID.
        self.pid = None
        # Our status file.
        self.status_file = config.get_daemon_status_file(self.name)
        # Do not send heartbeat messages to this daemons.
        self.no_heartbeat_daemons = []
        # Daemon handler process.
        self.daemon_handler_proc = None
        # Call parent class init.
        super().__init__(self.full_name, *args, **kwargs)

    def signal_handler(self, _signal, frame):
        """ Handle signals and notify ourselves via queue.put() """
        if self.daemon_startup.value:
            return
        signal_name = stuff.get_signal_name(_signal)
        if signal_name == "SIGHUP":
            log_msg = _("Received 'SIGHUP'.", log=True)[1]
            self.logger.warning(log_msg)
            if not self.loading:
                # Notify ourselves about the reload singal.
                self.comm_handler.send(recipient="controld", command="reload")
            return

        # A second signal while we are on our way out would run all of
        # the below again, from inside the first run. Asked before we
        # log anything, because a signal that arrives while we write
        # that line would already be a second run. Our own attribute and
        # not a shared one: the daemon handler process has to get
        # through here just like we do.
        if self.shutdown_started:
            return
        self.shutdown_started = True

        if signal_name == "SIGINT":
            log_msg = _("Exiting on Ctrl+C", log=True)[1]
            self.logger.warning(log_msg)
            stuff.kill_pid(self.pid)
        if signal_name == "SIGTERM":
            log_msg = _("Exiting on 'SIGTERM'.", log=True)[1]
            self.logger.warning(log_msg)

        config.daemon_shutdown = True
        config.master_failover = True

        # Shutdown happens in the daemon handler process. It is the one
        # that started the child daemons, so it is the only one that can
        # stop them: self.childs is filled after the fork, our copy of
        # it stays empty. We ask it to go down and wait for it to say it
        # is done.
        #
        # Both modes take this way now. In background mode we used to
        # terminate the handler first and then run the cleanup below
        # ourselves -- with an empty self.childs, so stop_all_childs()
        # had nothing to work with and every daemon it should have
        # stopped stayed behind.
        if self.pid == os.getpid():
            if self.daemon_handler_proc:
                try:
                    self.daemon_handler_proc.terminate()
                except Exception as e:
                    log_msg = _("Failed to stop daemon handler process: {error}", log=True)[1]
                    log_msg = log_msg.format(error=e)
                    self.logger.critical(log_msg)
            cleanup_done = False
            handler_gone = False
            deadline = time.time() + DAEMON_HANDLER_CLEANUP_WAIT
            while time.time() < deadline:
                if self._cleanup_done.value:
                    cleanup_done = True
                    break
                # A handler that is gone says nothing any more. It was
                # killed by the OOM killer, and we waited the whole 300
                # seconds for it (2026-11-27).
                if self.daemon_handler_proc:
                    if not self.daemon_handler_proc.is_alive():
                        handler_gone = True
                        break
                time.sleep(0.01)
            if cleanup_done:
                os._exit(0)
            if handler_gone:
                log_msg = _("Daemon handler process is gone. Cleaning up what we can.", log=True)[1]
                self.logger.critical(log_msg)
            # It did not get there. We cannot stop the child daemons in
            # its place, but the floating IP, the cache and the index
            # are ours as much as they are its, so we do what we can
            # instead of leaving all of it behind.
            if not handler_gone:
                log_msg = _("Daemon handler process did not finish its shutdown within {timeout} seconds. Cleaning up what we can.", log=True)[1]
                log_msg = log_msg.format(timeout=DAEMON_HANDLER_CLEANUP_WAIT)
                self.logger.critical(log_msg)
            # The child daemons are its children, so taking the tree
            # down is the only thing that keeps them from outliving us.
            # kill_pid() goes over the children before the process
            # itself, which is what makes that work.
            if self.daemon_handler_proc:
                try:
                    stuff.kill_pid(self.daemon_handler_proc.pid,
                                signal=9,
                                recursive=True,
                                timeout=DAEMON_KILL_WAIT)
                except Exception as e:
                    log_msg = _("Failed to kill daemon handler process: {error}", log=True)[1]
                    log_msg = log_msg.format(error=e)
                    self.logger.critical(log_msg)
            # A handler that died first left its child daemons to init,
            # out of the reach of the kill above.
            self.stop_orphan_childs()

        # Stop all child daemons.
        self.stop_all_childs()
        # We started FreeRADIUS, and clusterd that asked us to cannot
        # stop it: it runs as another user.
        self.stop_freeradius()
        # Close and remove message queues.
        self.comm_queue.close()
        self.comm_queue.unlink()
        self.comm_handler.close()
        self.comm_handler.unlink()

        # Deconfigure floating IP. This must be done at this stage to prevent an
        # orphan floating IP.
        if not self.keep_floating_ip():
            self.deconfigure_floating_ip()

        # Stop cache.
        self._stop_cache()
        # Stop index (e.g. postgresql).
        self._stop_index()

        log_msg = _("Control daemon shutdown succeeded.", log=True)[1]
        self.logger.info(log_msg)
        self._cleanup_done.value = True
        if os.path.exists(self.status_file):
            os.remove(self.status_file)
        # Remove pidfile.
        self.remove_pidfile()
        # Close shared objects.
        try:
            self._cleanup_done.close()
        except Exception as e:
            log_msg = _("Failed to close shared bool: {name}", log=True)[1]
            log_msg = log_msg.format(name=self._cleanup_done.name)
            self.logger.critical(log_msg)
        try:
            self.daemon_startup.close()
        except Exception as e:
            log_msg = _("Failed to close shared bool: {name}", log=True)[1]
            log_msg = log_msg.format(name=config.daemon_startup.name)
            self.logger.critical(log_msg)
        try:
            config._daemon_shutdown.close()
        except Exception as e:
            log_msg = _("Failed to close shared bool: {name}", log=True)[1]
            log_msg = log_msg.format(name=config._daemon_shutdown.name)
            self.logger.critical(log_msg)
        try:
            config._cluster_quorum.close()
        except Exception as e:
            log_msg = _("Failed to close shared bool: {name}", log=True)[1]
            log_msg = log_msg.format(name=config._cluster_quorum.name)
            self.logger.critical(log_msg)
        try:
            config._cluster_status.close()
        except Exception as e:
            log_msg = _("Failed to close shared bool: {name}", log=True)[1]
            log_msg = log_msg.format(name=config._cluster_status.name)
            self.logger.critical(log_msg)
        try:
            config._cluster_ip.close()
        except Exception as e:
            log_msg = _("Failed to close shared bool: {name}", log=True)[1]
            log_msg = log_msg.format(name=config._cluster_ip.name)
            self.logger.critical(log_msg)
        try:
            config._cluster_vote_participation.close()
        except Exception as e:
            log_msg = _("Failed to close shared bool: {name}", log=True)[1]
            log_msg = log_msg.format(name=config._cluster_vote_participation.name)
            self.logger.critical(log_msg)
        try:
            config._master_failover.close()
        except Exception as e:
            log_msg = _("Failed to close shared bool: {name}", log=True)[1]
            log_msg = log_msg.format(name=config._master_failover.name)
            self.logger.critical(log_msg)
        try:
            config._service_shutdown.close()
        except Exception as e:
            log_msg = _("Failed to close shared bool: {name}", log=True)[1]
            log_msg = log_msg.format(name=config._service_shutdown.name)
            self.logger.critical(log_msg)
        try:
            config._one_node_setup.close()
        except Exception as e:
            log_msg = _("Failed to close shared bool: {name}", log=True)[1]
            log_msg = log_msg.format(name=config._one_node_setup.name)
            self.logger.critical(log_msg)
        try:
            config._two_node_setup.close()
        except Exception as e:
            log_msg = _("Failed to close shared bool: {name}", log=True)[1]
            log_msg = log_msg.format(name=config._two_node_setup.name)
            self.logger.critical(log_msg)
        try:
            config._site_init.close()
        except Exception as e:
            log_msg = _("Failed to close shared bool: {name}", log=True)[1]
            log_msg = log_msg.format(name=config._site_init.name)
            self.logger.critical(log_msg)
        #try:
        #    multiprocessing.cluster_lock_event.unlink()
        #except Exception as e:
        #    log_msg = _("Failed to remove cluster event: {e}", log=True)
        #    log_msg = log_msg.format(e=e)
        #    self.logger.critical(log_msg)
        try:
            multiprocessing.cluster_in_event.unlink()
        except Exception as e:
            log_msg = _("Failed to remove cluster event: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        try:
            multiprocessing.cluster_out_event.unlink()
        except Exception as e:
            log_msg = _("Failed to remove cluster event: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        try:
            multiprocessing.two_node_setup_event.unlink()
        except Exception as e:
            log_msg = _("Failed to remove cluster event: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        os._exit(0)

    @property
    def comm_handler(self):
        """ Get comm handler for this process. """
        comm_handler = self.comm_queue.get_handler(self.comm_id)
        return comm_handler

    def configure_floating_ip(self, address):
        """ Configure floating IP. """
        if address != self.floating_address:
            self.deconfigure_floating_ip()
        interface = config.floating_ip_iface
        try:
            net.configure_floating_ip(address, interface=interface)
        except AddressAlreadyAssigned as e:
            log_msg = str(e)
            self.logger.warning(log_msg)
        except AddressAlreadyInUse as e:
            log_msg = str(e)
            self.logger.warning(log_msg)
        except Exception as e:
            msg, log_msg = _("Unable to configure floating IP for site: {site}: {error}", log=True)
            msg = msg.format(site=config.site, error=e)
            log_msg = log_msg.format(site=config.site, error=e)
            self.logger.critical(log_msg)
            raise Exception(msg) from e
        finally:
            # Remember address we configured.
            self.floating_address = address
        # The load balancer lives on the address, and binding its port
        # takes the privileges we have and the other daemons do not.
        if config.start_haproxy:
            self.start_haproxy()
        config.cluster_ip = True

    def start_freeradius(self):
        """ Start FreeRADIUS. """
        from otpme.lib.freeradius.utils import start
        from otpme.lib.freeradius.utils import status
        try:
            status()
        except Exception:
            pass
        else:
            return
        try:
            start()
        except Exception as e:
            log_msg = _("Failed to start freeradius: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        else:
            log_msg = _("Started freeradius.", log=True)[1]
            self.logger.info(log_msg)

    def stop_freeradius(self):
        """ Stop FreeRADIUS. """
        from otpme.lib.freeradius.utils import stop
        from otpme.lib.freeradius.utils import status
        try:
            status()
        except Exception:
            return
        try:
            stop()
        except Exception as e:
            log_msg = _("Failed to stop freeradius: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        else:
            log_msg = _("Stopped freeradius.", log=True)[1]
            self.logger.info(log_msg)

    def reload_freeradius(self):
        """ Let FreeRADIUS pick up changed clients and certificates. """
        from otpme.lib.freeradius.utils import reload
        try:
            reload()
        except NotRunning:
            return
        except Exception as e:
            log_msg = _("Failed to reload radius: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        else:
            log_msg = _("Freeradius reloaded.", log=True)[1]
            self.logger.info(log_msg)

    def start_haproxy(self):
        """ Start the LDAP load balancer. """
        from otpme.lib.haproxy.utils import start
        try:
            start()
        except AlreadyRunning:
            return
        except Exception as e:
            log_msg = _("Failed to start haproxy: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        else:
            log_msg = _("Started haproxy.", log=True)[1]
            self.logger.info(log_msg)

    def stop_haproxy(self):
        """ Stop the LDAP load balancer. """
        from otpme.lib.haproxy.utils import stop
        from otpme.lib.haproxy.utils import status
        try:
            status()
        except Exception:
            return
        try:
            stop()
        except Exception as e:
            log_msg = _("Failed to stop haproxy: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        else:
            log_msg = _("Stopped haproxy.", log=True)[1]
            self.logger.info(log_msg)

    def reload_haproxy(self):
        """ Let the load balancer pick up a changed member node list. """
        from otpme.lib.haproxy.utils import reload
        try:
            reload()
        except NotRunning:
            return
        except Exception as e:
            log_msg = _("Failed to reload haproxy: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)

    def keep_floating_ip(self):
        """ Whether the site address is never taken down here: a one
        node setup on 127.0.0.1, or KEEP_FLOATING_IP. And on a host: only
        a node ever holds the floating IP, and a host need not have what
        it takes to look (pyroute2). The stop of a host failed with
        "Unable to deconfigure floating IP ...: No module named
        'pyroute2'" (2026-11-27). """
        try:
            host_type = config.host_data['type']
        except Exception:
            host_type = None
        if host_type != "node":
            return True
        if config.site_address == "127.0.0.1":
            return True
        if config.keep_floating_ip:
            return True
        return False

    def remove_stale_floating_ip(self):
        """ Take down a floating IP an earlier run left on this node.

        On start we are not the master node: clusterd sets the address
        when we are elected. One left from a shutdown that did not get
        through (a daemon handler that died, see signal_handler()) made
        this node answer for the master: it asked itself for the sync
        list and got "Permission denied" (2026-11-27), and another
        master had the same address.
        """
        if self.keep_floating_ip():
            return
        address = config.site_address
        if not address:
            return
        try:
            interface = net.get_address_info(address)[0]
        except Exception as e:
            log_msg = _("Failed to check for a floating IP left over: {address}: {error}", log=True)[1]
            log_msg = log_msg.format(address=address, error=e)
            self.logger.warning(log_msg)
            return
        if not interface:
            return
        log_msg = _("Removing floating IP left over from an earlier run: {address} ({interface})", log=True)[1]
        log_msg = log_msg.format(address=address, interface=interface)
        self.logger.warning(log_msg)
        try:
            net.deconfigure_floating_ip(address)
        except Exception as e:
            log_msg = _("Failed to remove floating IP: {address}: {error}", log=True)[1]
            log_msg = log_msg.format(address=address, error=e)
            self.logger.critical(log_msg)

    def deconfigure_floating_ip(self, address=None):
        """ Deconfigure floating IP. """
        # It listens on the address we are about to give up.
        if config.start_haproxy:
            self.stop_haproxy()
        if address is None and self.floating_address is not None:
            address = self.floating_address
        # The address is set in the daemon handler process. Without it
        # (the main process cleaning up after a handler that is gone, or
        # an address an earlier run left) it is the site address, which
        # is the only one we set. net.deconfigure_floating_ip() leaves it
        # alone where it is not ours. Never the address we keep: that
        # may be 127.0.0.1 of a one node setup.
        if address is None and not self.keep_floating_ip():
            address = config.site_address
        if not address:
            return
        try:
            net.deconfigure_floating_ip(address)
        except Exception as e:
            msg, log_msg = _("Unable to deconfigure floating IP for site: {site}: {error}", log=True)
            msg = msg.format(site=config.site, error=e)
            log_msg = log_msg.format(site=config.site, error=e)
            self.logger.critical(log_msg)
            raise Exception(msg) from e
        config.cluster_ip = False

    def configure(self):
        """ Make sure we are configured correctly. """
        if not "name" in config.host_data or not config.host_data['name']:
            msg = _("Don't know my hostname. Please make sure {file} points to the correct OTPme object UUID.")
            msg = msg.format(file=config.uuid_file)
            raise OTPmeException(msg)

        if not config.host_data['type']:
            msg = _("Uuhh, '{hostname}' does not have host type set. This is most likely a result of a broken object configuration.")
            msg = msg.format(hostname=config.host_data['name'])
            raise OTPmeException(msg)

        # Daemons we have to handle and their start order.
        if config.host_data['type'] == "node":
            self.daemons = list(NODE_DAEMONS)
        if config.host_data['type'] == "host":
            self.daemons = list(HOST_DAEMONS)
            if config.sso_server:
                self.daemons.append("httpd")
            if config.backup_server:
                self.daemons.append("backupd")
        child_daemons = list(self.daemons)

        # Stop child daemons not needed anymore.
        all_childs = set(list(self.childs) + child_daemons)
        for x in all_childs:
            if x in child_daemons:
                if x not in self.childs:
                    self.childs[x] = {}
                continue
            if x not in self.childs:
                continue
            # One we no longer want, e.g. httpd on a host after
            # SSO_SERVER was unset. Left running it would keep serving,
            # and be watched for good: a reload kept every daemon that
            # still ran, because of the ones below.
            if x not in ON_DEMAND_DAEMONS:
                log_msg = _("Stopping child daemon that is no longer configured: {daemon}", log=True)[1]
                log_msg = log_msg.format(daemon=x)
                self.logger.info(log_msg)
                self.stop_child(x)
                self.childs.pop(x)
                continue
            # The daemons we start on demand (ldapd, idled and racd,
            # started by clusterd) are on purpose not on the lists
            # above. Forgetting a running one here would leave a
            # process that nobody stops and nobody watches: these two
            # lists are what stop_all_childs() and ensure_daemons()
            # walk. So keep it, and put it back on the list a reload
            # just rebuilt without it.
            daemon_proc = self.get_child(x)
            # Not daemon_proc.is_alive() on its own: outside the process
            # that started the daemon that raises, and the entry would
            # be dropped here for a daemon that is running perfectly
            # well -- which is the very thing the comment above says
            # must not happen. child_is_alive() asks the pid in that
            # case.
            if daemon_proc is None:
                child_running = False
            else:
                try:
                    child_running = self.child_is_alive(daemon_proc)
                except Exception:
                    child_running = False
            if child_running:
                if x not in self.daemons:
                    self.daemons.append(x)
                continue
            self.childs.pop(x)
            log_msg = _("Removing child daemon.", log=True)[1]
            self.logger.info(log_msg)

    def run(self):
        """ Start daemon loop. """
        from otpme.lib import filetools
        # Register modules.
        register_modules()
        # Set own PID.
        self.pid = os.getpid()
        # Set daemon mode.
        config.daemon_mode = True
        config.daemon_name = self.name
        # Make sure we use direct backend access.
        config.use_backend = True
        # Create OTPmeFS mount point root dir.
        if config.mount_root_dir:
            directories = {
                            config.mount_root_dir : 0o770,
                        }
            filetools.ensure_fs_permissions(directories=directories,
                                            user="root",
                                            group=config.realm_users_group)
        # Handle multiprocessing stuff.
        multiprocessing.atfork()
        # Enable file logging if run in daemon  mode.
        if config.daemonize:
            config.file_logging = True
        if not config.debug_enabled:
            config.file_logging = True
        # Setup logger.
        log_banner = f"{self.full_name}:"
        self.logger = config.setup_logger(banner=log_banner, pid=True)

        if not os.path.exists(config.uuid_file):
            msg = _("Host is not a realm member.")
            raise OTPmeException(msg)

        # Every connection is encrypted with AES-GCM. Without AES in the
        # CPU that is slow enough to show (share reads at half speed).
        from otpme.lib.encryption.session_cipher import has_aes_hardware
        if has_aes_hardware() is False:
            log_msg = _("This CPU has no AES instructions (AES-NI): the encryption of the connections runs in software and is slow. In a VM give it the CPU type of the host.", log=True)[1]
            self.logger.warning(log_msg)

        ## Blacklists for exit handler decorator.
        #blacklist_methods = [
        #                    '__getattr__',
        #                    '__setattr__',
        #                    'otpme.lib.ldap',
        #                    'otpme.lib.debug',
        #                    'otpme.lib.cache',
        #                    'otpme.lib.socket',
        #                    'otpme.lib.daemon',
        #                    'otpme.lib.locking',
        #                    'otpme.lib.filetools',
        #                    #'otpme.lib.protocols',
        #                    'otpme.lib.multiprocessing',
        #                    ]
        #blacklist_functions = blacklist_methods
        ## Add exit handler decorator to ensure clean process exit (e.g. on signal).
        #add_decorators(decorator=handle_exit,
        #            blacklist_methods=blacklist_methods,
        #            blacklist_functions=blacklist_functions)

        multiprocessing.cluster_in_event = multiprocessing.Event()
        multiprocessing.cluster_out_event = multiprocessing.Event()
        multiprocessing.two_node_setup_event = multiprocessing.Event()
        #multiprocessing.cluster_lock_event = multiprocessing.Event()

        daemon_startup = "otpme-daemon-startup"
        try:
            self.daemon_startup = multiprocessing.get_bool(daemon_startup,
                                                        random_name=False)
        except Exception as e:
            log_msg = _("Failed to get shared bool: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        # Mark daemon startup as True.
        self.daemon_startup.value = True
        daemon_shutdown = "otpme-daemon-shutdown"
        try:
            config._daemon_shutdown = multiprocessing.get_bool(daemon_shutdown,
                                                            random_name=False)
        except Exception as e:
            log_msg = _("Failed to get shared bool: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        cluster_quorum = "otpme-cluster-quorum"
        try:
            config._cluster_quorum = multiprocessing.get_bool(cluster_quorum,
                                                            random_name=False)
        except Exception as e:
            log_msg = _("Failed to get shared bool: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        cluster_status = "otpme-cluster-status"
        try:
            config._cluster_status = multiprocessing.get_bool(cluster_status,
                                                            random_name=False)
        except Exception as e:
            log_msg = _("Failed to get shared bool: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        cluster_ip = "otpme-cluster-ip"
        try:
            config._cluster_ip = multiprocessing.get_bool(cluster_ip,
                                                        random_name=False)
        except Exception as e:
            log_msg = _("Failed to get shared bool: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        cluster_vote_participation = "otpme-cluster-vote-participation"
        try:
            config._cluster_vote_participation = multiprocessing.get_bool(cluster_vote_participation,
                                                                        random_name=False)
        except Exception as e:
            log_msg = _("Failed to get shared bool: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        master_failover = "otpme-master-failover"
        try:
            config._master_failover = multiprocessing.get_bool(master_failover,
                                                            random_name=False)
        except Exception as e:
            log_msg = _("Failed to get shared bool: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        service_shutdown = "otpme-service-shutdown"
        try:
            config._service_shutdown = multiprocessing.get_bool(service_shutdown,
                                                            random_name=False)
        except Exception as e:
            log_msg = _("Failed to get shared bool: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        one_node_setup = "otpme-one-node-setup"
        try:
            config._one_node_setup = multiprocessing.get_bool(one_node_setup,
                                                            random_name=False)
        except Exception as e:
            log_msg = _("Failed to get shared bool: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        two_node_setup = "otpme-two-node-setup"
        try:
            config._two_node_setup = multiprocessing.get_bool(two_node_setup,
                                                            random_name=False)
        except Exception as e:
            log_msg = _("Failed to get shared bool: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        cleanup_done_name = f"{self.name}:cleanup_done"
        try:
            self._cleanup_done = multiprocessing.get_bool(cleanup_done_name,
                                                        random_name=False)
        except Exception as e:
            log_msg = _("Failed to get shared bool: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        site_init = "otpme-site-init"
        try:
            config._site_init = multiprocessing.get_bool(site_init,
                                                        random_name=False)
        except Exception as e:
            log_msg = _("Failed to get shared bool: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        # Start index (e.g. postgresql).
        try:
            self._start_index()
        except Exception as e:
            log_msg = _("Failed to start index: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        # Start cache.
        try:
            self._start_cache()
        except Exception as e:
            log_msg = _("Failed to start cache: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        # Flush cache if configured.
        if config.flush_cache_on_start:
            try:
                self._flush_cache()
            except Exception as e:
                log_msg = _("Failed to flush cache: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)

        # Init cache.
        try:
            cache.init()
        except Exception as e:
            log_msg = _("Failed to init cache: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        try:
            cache.enable()
        except Exception as e:
            log_msg = _("Failed to enable cache: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        # Init OTPme (e.g. get config.host_data).
        try:
            init_otpme()
        except Exception as e:
            log_msg = _("Failed to init OTPme: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
            config.raise_exception()

        # Enable file logging if not in debug mode.
        if not config.debug_enabled:
            try:
                config.reload()
            except Exception as e:
                log_msg = _("Failed to reload config: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)

        # Configure ourselves.
        try:
            self.configure()
        except Exception as e:
            log_msg = _("Failed to configure controld: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
            config.raise_exception()

        # Before any daemon starts: we are no master yet.
        self.remove_stale_floating_ip()

        # Interprocess communication queue.
        try:
            self.comm_queue = multiprocessing.InterProcessQueue(CONTROLD_QUEUE_NAME)
        except Exception as e:
            log_msg = _("Failed to init interprocess queue: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        # Set signal handler after we finished initialization.
        signal.signal(signal.SIGTERM, self.signal_handler)
        signal.signal(signal.SIGINT, self.signal_handler)
        signal.signal(signal.SIGHUP, self.signal_handler)

        # Create shared objects.
        try:
            multiprocessing.create_shared_objects()
        except Exception as e:
            log_msg = _("Failed to create shared objects: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        # Set daemon status.
        config.daemon_status = "running"

        log_msg = _("Updating host data...", log=True)[1]
        self.logger.info(log_msg)
        try:
            host.update_data()
        except Exception as e:
            log_msg = _("Failed to update host data: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
            config.raise_exception()

        # Load sync status from file.
        try:
            config.load_sync_status()
        except Exception as e:
            log_msg = _("Failed to load sync status: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        log_msg = _("{name} started", log=True)[1]
        log_msg = log_msg.format(name=self.full_name)
        self.logger.info(log_msg)

        # Start process to handle daemon commands. This is needed to prevent
        # problems when child daemons are started from a process of controld.
        # It shares our memory, see freeze_objects().
        multiprocessing.freeze_objects()
        try:
            self.daemon_handler_proc = multiprocessing.start_process(name=self.name,
                                                                target=self._run)
        except Exception as e:
            log_msg = _("Failed to start daemon handler process: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        # Wait for command process to startup child daemons.
        try:
            self.comm_handler.send(self.child_comm_id, command="start_daemons")
        except Exception as e:
            log_msg = _("Failed to send daemon start command to handler process: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        while True:
            try:
                sender, \
                startup_message, \
                data = self.comm_handler.recv(timeout=0.01)
            except TimeoutReached:
                startup_message = None
            except ExitOnSignal:
                sys.exit(0)
            if startup_message is None:
                continue
            if startup_message == "daemons_ready":
                break
            #if startup_message == "quit":
            #    sys.exit()
            log_msg = _("Failed to get daemon command: {message}", log=True)[1]
            log_msg = log_msg.format(message=startup_message)
            self.logger.critical(log_msg)
            sys.exit(1)

        last_host_data_reload = 0
        # FIXME: make this an config file option?
        host_data_reload_interval = 30
        # Set shorter interval for first keepalive packet because hostd will
        # start first sync after receiving the first keepalive packet.
        first_run = True
        # Interval in seconds we check for child daemons to be healthy.
        keepalive_interval = config.controld_heartbeat_interval
        while True:
            # Get next interval we have to wait for.
            if first_run:
                first_run = False
            else:
                time.sleep(keepalive_interval)
            # Send keepalive command to command process.
            self.comm_handler.send(self.child_comm_id, command="send_keepalive")
            # Try to update our host data.
            host_data_age = time.time() - last_host_data_reload
            if host_data_age < host_data_reload_interval:
                continue
            try:
                host.update_data()
                last_host_data_reload = time.time()
            except Exception as e:
                log_msg = _("Failed to update host data: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
                config.raise_exception()

        self.daemon_handler_proc.join()

    def _run(self):
        """ Run loop to handle daemon commands. """
        # Handle multiprocessing stuff.
        multiprocessing.atfork()
        # Setup logger (e.g. to syslog server).
        log_banner = f"{self.full_name}:"
        self.logger = log.setup_logger(banner=log_banner, pid=True)
        # Set process title for handler process.
        proctitle = f"{self.full_name} (daemon handler)"
        try:
            setproctitle.setproctitle(proctitle)
        except Exception as e:
            log_msg = _("Failed to set proctitle: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        self.comm_id = self.child_comm_id

        while True:
            try:
                sender, command, data = self.comm_handler.recv()
            except TimeoutReached:
                continue
            except ExitOnSignal:
                break
            except EOFError as e:
                log_msg = _("EOFError while receiving command: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
                continue
            except IOError as e:
                log_msg = _("IOError while receiving command: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
                continue
            except Exception as e:
                log_msg = _("Failed to get daemon command: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg, exc_info=True)
                continue

            if command == "start_daemons":
                # Start child daemons.
                try:
                    start_status = self.ensure_daemons()
                except Exception as e:
                    start_status = False
                    log_msg = _("Failed to start daemons: {error}", log=True)[1]
                    log_msg = log_msg.format(error=e)
                    self.logger.critical(log_msg)
                if start_status is False:
                    # Inform main process about failure.
                    self.comm_handler.send(sender, command="startup_failed")
                    # Leave loop to stop daemons.
                    break
                #if start_status is None:
                #    # Inform main process about daemon shutdown.
                #    self.comm_handler.send(sender, command="quit")
                #    # Leave loop to stop daemons.
                #    break
                # Inform main process about startup.
                self.comm_handler.send(sender, command="daemons_ready")
                self.daemon_startup.value = False
            elif command == "send_keepalive":
                self.ensure_daemons()
            elif command == "configure_floating_ip":
                try:
                    self.configure_floating_ip(config.site_address)
                except Exception as e:
                    log_msg = _("Failed to configure floating IP: {error}", log=True)[1]
                    log_msg = log_msg.format(error=e)
                    self.logger.critical(log_msg)
                    config.raise_exception()
                self.comm_handler.send(sender, command="ip_configured")
            elif command == "deconfigure_floating_ip":
                self.deconfigure_floating_ip()
                self.comm_handler.send(sender, command="ip_deconfigured")
            elif command == "reload_haproxy":
                # A member node came or went, so the balancer has to
                # learn about it.
                if config.start_haproxy:
                    self.reload_haproxy()
            elif command == "start_freeradius":
                # clusterd decides, but runs as the OTPme user: FreeRADIUS
                # is started as root and changes to FREERADIUS_USER itself.
                if config.start_freeradius:
                    self.start_freeradius()
            elif command == "stop_freeradius":
                self.stop_freeradius()
            elif command == "reload_freeradius":
                if config.start_freeradius:
                    self.reload_freeradius()
            elif command == "reload":
                try:
                    daemon_name = data['daemon']
                except Exception:
                    daemon_name = None
                if daemon_name:
                    if daemon_name in self.daemons:
                        self._reload_child(daemon_name)
                else:
                    self._reload()
            elif command == "restart":
                try:
                    daemon_name = data['daemon']
                except Exception:
                    continue
                if daemon_name not in self.daemons:
                    continue
                if config.master_node and daemon_name == "clusterd":
                    log_msg = _("Not restarting clusterd on master node.", log=True)[1]
                    self.logger.warning(log_msg)
                    continue
                self.stop_child(daemon_name)
                self.start_daemon(daemon_name)
            elif command == "start":
                try:
                    daemon_name = data['daemon']
                except Exception:
                    continue
                self.start_on_demand(daemon_name)
            elif command == "stop":
                try:
                    daemon_name = data['daemon']
                except Exception:
                    continue
                try:
                    self.daemons.remove(daemon_name)
                except Exception:
                    pass
                self.stop_child(daemon_name)
            else:
                log_msg = _("Unknown daemon command: {command}", log=True)[1]
                log_msg = log_msg.format(command=command)
                self.logger.warning(log_msg)

    def _start_index(self):
        """ Start index. """
        _index = config.get_index_module()
        if not _index.need_start:
            return
        if config.autostart_index:
            if _index.status():
                return
            _index.start()
            _index.wait_for_start()
            return
        if _index.status():
            return
        msg, log_msg = _("Index not started.", log=True)
        error_message(msg)
        self.logger.critical(log_msg)
        sys.exit(1)

    def _reload_index(self):
        """ Stop index. """
        _index = config.get_index_module()
        if not _index.need_start:
            return
        if not _index.status():
            return
        _index._reload()

    def _stop_index(self):
        """ Stop index. """
        _index = config.get_index_module()
        if not _index.need_start:
            return
        if not config.autostart_index:
            return
        if not _index.status():
            return
        _index.stop()

    def _start_cache(self):
        """ Start cache. """
        _cache = config.get_cache_module()
        if config.autostart_cache:
            if _cache.status():
                return
            _cache.start()
            _cache.wait_for_start()
            return
        if _cache.status():
            return
        msg, log_msg = _("Cache not started.", log=True)
        error_message(msg)
        self.logger.critical(log_msg)
        sys.exit(1)

    def _stop_cache(self):
        """ Stop cache. """
        if not config.autostart_cache:
            return
        _cache = config.get_cache_module()
        if not _cache.status():
            return
        _cache.stop()

    def _flush_cache(self):
        """ Flush cache. """
        _cache = config.get_cache_module()
        if not _cache.status():
            msg = _("Cache not started.")
            raise NotRunning(msg)
        _cache.flushall()

    def start_on_demand(self, daemon_name):
        """ Start a daemon we are asked for, unless it runs already.

        A second one would take the place of the first in self.childs:
        nobody stops the first one any more, and it keeps its port. """
        if daemon_name not in self.daemons:
            self.daemons.append(daemon_name)
        daemon = self.get_child(daemon_name)
        if daemon and self.child_is_alive(daemon):
            log_msg = _("Child daemon '{daemon} ({pid})' is running already, not starting it again.", log=True)[1]
            log_msg = log_msg.format(daemon=daemon_name, pid=daemon.pid)
            self.logger.warning(log_msg)
            return
        self.start_daemon(daemon_name)

    def start_daemon(self, daemon_name, reload=False, master_node=False):
        """ Start child daemon by name. """
        from otpme.lib.daemon.hostd import HostDaemon
        if config.host_data['type'] == "node":
            from otpme.lib.daemon.fsd import FsDaemon
            from otpme.lib.daemon.ssod import SSODaemon
            from otpme.lib.daemon.idled import IdleDaemon
            from otpme.lib.daemon.racd import RacDaemon
            from otpme.lib.daemon.restd import RestDaemon
            from otpme.lib.daemon.httpd import HttpDaemon
            from otpme.lib.daemon.authd import AuthDaemon
            from otpme.lib.daemon.mgmtd import MgmtDaemon
            from otpme.lib.daemon.syncd import SyncDaemon
            from otpme.lib.daemon.joind import JoinDaemon
            from otpme.lib.daemon.ldapd import LdapDaemon
            from otpme.lib.daemon.scriptd import ScriptDaemon
            from otpme.lib.daemon.backupd import BackupDaemon
            from otpme.lib.daemon.clusterd import ClusterDaemon
            from otpme.lib.daemon.confd import ConfDaemon
        else:
            from otpme.lib.daemon.confd import ConfDaemon
            if config.backup_server:
                from otpme.lib.daemon.backupd import BackupDaemon
            if config.sso_server:
                from otpme.lib.daemon.httpd import HttpDaemon

        # Set daemon user/group.
        daemon_user = config.user
        daemon_group = config.group
        if daemon_name == "confd":
            # The one daemon that keeps the privileges we start it with:
            # installing a package or writing a file below /etc needs
            # them, see daemon/confd.py.
            daemon_user = "root"
            daemon_group = "root"

        if daemon_name == "authd":
            daemon_class = AuthDaemon
        elif daemon_name == "hostd":
            daemon_class = HostDaemon
        elif daemon_name == "joind":
            daemon_class = JoinDaemon
        elif daemon_name == "httpd":
            daemon_class = HttpDaemon
        elif daemon_name == "ldapd":
            daemon_class = LdapDaemon
        elif daemon_name == "mgmtd":
            daemon_class = MgmtDaemon
        elif daemon_name == "syncd":
            daemon_class = SyncDaemon
        elif daemon_name == "scriptd":
            daemon_class = ScriptDaemon
        elif daemon_name == "ssod":
            daemon_class = SSODaemon
        elif daemon_name == "idled":
            daemon_class = IdleDaemon
        elif daemon_name == "racd":
            daemon_class = RacDaemon
        elif daemon_name == "restd":
            daemon_class = RestDaemon
        elif daemon_name == "fsd":
            daemon_class = FsDaemon
        elif daemon_name == "backupd":
            daemon_class = BackupDaemon
        elif daemon_name == "clusterd":
            daemon_class = ClusterDaemon
        elif daemon_name == "confd":
            daemon_class = ConfDaemon
        else:
            msg = _("Got unknown daemon: {daemon}")
            msg = msg.format(daemon=daemon_name)
            raise OTPmeException(msg)

        try:
            daemon = daemon_class(daemon_name, daemon_user, daemon_group)
        except Exception as e:
            log_msg = _("Unable to load daemon class: {daemon_class}: {error}", log=True)[1]
            log_msg = log_msg.format(daemon_class=daemon_class, error=e)
            self.logger.critical(log_msg)
            config.raise_exception()
            return

        try:
            add_result = self.add_child(daemon, reload=reload,
                                        master_node=master_node)
        except Exception as e:
            log_msg = _("Failed to start child daemon: {daemon}: {error}", log=True)[1]
            log_msg = log_msg.format(daemon=daemon.name, error=e)
            self.logger.critical(log_msg)
            add_result = False

        return add_result

    def ensure_daemons(self):
        for x in self.daemons:
            try:
                if self.ensure_daemon(x):
                    continue
            except Exception as e:
                log_msg = _("Failed to ensure daemon: {daemon}: {error}", log=True)[1]
                log_msg = log_msg.format(daemon=x, error=e)
                self.logger.critical(log_msg)
                return False
            return False
        return True

    def ensure_daemon(self, daemon_name):
        """ Make sure given daemon is running. """
        retry = config.controld_heartbeat_retry
        retry_interval = config.controld_heartbeat_retry_interval
        heartbeat_timeout = config.controld_heartbeat_timeout

        # Try to get daemon instance.
        daemon = self.get_child(daemon_name)

        if not daemon:
            log_msg = _("Starting {daemon}", log=True)[1]
            log_msg = log_msg.format(daemon=daemon_name)
            self.logger.debug(log_msg)
            self.start_daemon(daemon_name)
            return True

        # Do not send heartbeat to some daemons.
        if daemon_name in self.no_heartbeat_daemons:
            return True

        retry_count = 0
        while True:
            retry_count += 1
            # Send heartbeat message.
            try:
                self.comm_handler.send(daemon_name, command="ping")
                self.childs[daemon_name]['status'] = "ping"
                heartbeat_sent = True
            except Exception as e:
                log_msg = _("Unable to send heartbeat packet to: {daemon}", log=True)[1]
                log_msg = log_msg.format(daemon=daemon_name)
                self.logger.critical(log_msg, exc_info=True)
                heartbeat_sent = False

            if heartbeat_sent:
                # Try to get heartbeat response.
                try:
                    sender, \
                    ping_response, \
                    data = self.comm_handler.recv(sender=daemon_name,
                                            command="pong",
                                            timeout=heartbeat_timeout)
                except TimeoutReached:
                    ping_response = None
                except ExitOnSignal:
                    break
                except Exception as e:
                    log_msg = _("Failed to receive heartbeat response: {daemon}: {error_type}", log=True)[1]
                    log_msg = log_msg.format(daemon=daemon_name, error_type=type(e))
                    self.logger.critical(log_msg, exc_info=True)
                    ping_response = None
                # Check for heartbeat response. Nothing but the pong comes
                # back here now, so a daemon that sends us something unasked
                # while we are waiting no longer counts as one that answered
                # wrongly -- and its message is not eaten either. What is
                # left is the answer or nothing, and nothing is a retry.
                if ping_response:
                    #if ping_response == "down":
                    #    return
                    #if ping_response == "quit":
                    #    return
                    self.childs[daemon_name]['status'] = "ready"
                    return True

            if retry == retry_count:
                log_msg = _("Daemon '{daemon}' is not responding. Trying to restart...", log=True)[1]
                log_msg = log_msg.format(daemon=daemon_name)
                self.logger.critical(log_msg)
                self.stop_child(daemon_name)
                self.start_daemon(daemon_name)
                return False

            log_msg = _("Daemon '{daemon}' is not responding. Retrying in {interval} seconds...", log=True)[1]
            log_msg = log_msg.format(daemon=daemon_name, interval=retry_interval)
            self.logger.critical(log_msg)
            time.sleep(retry_interval)

    def _reload(self):
        """ Daemon reload. """
        log_msg = _("Starting config reload...", log=True)[1]
        self.logger.info(log_msg)
        # Set our status to config loading to prevent another
        # SIGTERM to initiate another reload which may confuse us.
        self.loading = True
        # Reload config.
        config.reload()
        # Re-init.
        init_otpme()
        # Check for config changes: stops the daemons we no longer
        # want, the new ones are started by the next keepalive.
        self.configure()
        # Send reload command to child daemons.
        for x in self.daemons:
            self._reload_child(x)

        # Reload DB.
        self._reload_index()

        # Reset variables.
        self.loading = False
        log_msg = _("Finished config reload...", log=True)[1]
        self.logger.info(log_msg)

    def _reload_child(self, daemon_name):
        """ Send reload command to child daemon. """
        if not self.get_child(daemon_name):
            # We have none: its start failed and add_child() took it
            # back out again. There is nothing to reload, and
            # ensure_daemon() is the one that starts it over.
            log_msg = _("Not reloading child daemon that is not running: {daemon}", log=True)[1]
            log_msg = log_msg.format(daemon=daemon_name)
            self.logger.warning(log_msg)
            return
        log_msg = _("Sending reload command to child daemon: {daemon}", log=True)[1]
        log_msg = log_msg.format(daemon=daemon_name)
        self.logger.info(log_msg)
        self.childs[daemon_name]['status'] = "reload"
        try:
            self.comm_handler.send(recipient=daemon_name, command="reload")
        except Exception as e:
            log_msg = _("Unable to send reload signal to: {daemon}: {error}", log=True)[1]
            log_msg = log_msg.format(daemon=daemon_name, error=e)
            self.logger.critical(log_msg)

        # Max wait for child daemon reload — a wall-clock deadline
        # (the previous count_wait counter was never incremented, so
        # the escalation to restart never fired).
        deadline = time.monotonic() + 15
        # Wait until we get 'reload_done' response from child daemon.
        while True:
            if time.monotonic() >= deadline:
                log_msg = _("Child daemon '{daemon}' does not respond to reload command. Restarting...", log=True)[1]
                log_msg = log_msg.format(daemon=daemon_name)
                self.logger.info(log_msg)
                self.stop_child(daemon_name)
                self.start_daemon(daemon_name)
                break
            try:
                # Only the two answers this waits for, so a message the
                # daemon sends unasked is not read and dropped here.
                sender, response, data = self.comm_handler.recv(sender=daemon_name,
                                                                command=[
                                                                    "reload_shutdown",
                                                                    "reload_done",
                                                                    ],
                                                                timeout=0.01)
            except TimeoutReached:
                continue
            except ExitOnSignal:
                break
            except Exception as e:
                log_msg = _("Failed to get daemon reload response: {daemon}: {error}", log=True)[1]
                log_msg = log_msg.format(daemon=daemon_name, error=e)
                self.logger.critical(log_msg, exc_info=True)
                continue

            if response == "reload_shutdown":
                log_msg = _("Child daemon '{daemon}' needs a restart to reload its config.", log=True)[1]
                log_msg = log_msg.format(daemon=daemon_name)
                self.logger.info(log_msg)
                master_node = config.master_node
                self.stop_child(daemon_name)
                self.start_daemon(daemon_name, reload=True,
                                master_node=master_node)
                break
            if response == "reload_done":
                self.childs[sender]['status'] = "ready"
                break

    def add_child(self, daemon, reload=False, master_node=False):
        """ Start a child daemon and add it to self.childs dictionary. """
        # We must use the sync manager here to get a successful daemon shutdown.
        comm_handler = self.comm_queue.get_handler(daemon.name)

        # Add reload kwarg to daemon start.
        target_kwargs = {'reload':reload, 'master_node':master_node}

        # The daemon shares our memory, and start_daemon() may just have
        # loaded its module.
        multiprocessing.freeze_objects()

        # Create process instance.
        p = multiprocessing.start_process(name=daemon.name,
                                        target=daemon.run,
                                        target_args=(comm_handler,),
                                        target_kwargs=target_kwargs)
        # Written down before we know whether it made it: a daemon that
        # does not report back is running nevertheless, together with
        # everything it forked, and stop_child() below is what gets rid
        # of it. Without the entry it would be a process we never heard
        # of -- it survives every shutdown we do from here on, because
        # stop_all_childs() only knows what stands in here, and it keeps
        # answering: the listen sockets of ldapd carry SO_REUSEPORT, so
        # a leftover does not even keep the next one from starting.
        self.childs[daemon.name] = {
                            'status'    : 'starting',
                            'instance'  : p,
                            }
        startup_timeout = 15
        try:
            sender, \
            response, \
            data = self.comm_handler.recv(sender=daemon.name,
                                        command="ready",
                                        timeout=startup_timeout)
        except Exception as e:
            log_msg = _("Error getting startup response from {daemon}: {error}", log=True)[1]
            log_msg = log_msg.format(daemon=daemon.name, error=e)
            self.logger.critical(log_msg, exc_info=True)
            self.stop_child(daemon.name)
            self.childs.pop(daemon.name, None)
            return False

        if response == "ready":
            daemon_status = response
            log_msg = _("Got 'ready' message from {daemon}.", log=True)[1]
            log_msg = log_msg.format(daemon=daemon.name)
            self.logger.info(log_msg)
        else:
            daemon_status = False
            log_msg = _("Error starting {daemon}: Wrong response: {response}", log=True)[1]
            log_msg = log_msg.format(daemon=daemon.name, response=response)
            self.logger.critical(log_msg)

        if daemon_status is False:
            self.stop_child(daemon.name)
            self.childs.pop(daemon.name, None)
            return

        # Add daemon instance and queues used for communication to shared
        # dictionary.
        self.childs[daemon.name] = {
                            'status'    : 'running',
                            'instance'  : p,
                            }

        return daemon_status

    def get_child(self, child_name):
        """ Get child daemon process. """
        try:
            daemon = self.childs[child_name]['instance']
        except Exception:
            return
        return daemon

    def child_is_alive(self, daemon):
        """ Whether a child daemon is still running.

        Process.is_alive() answers only in the process that started the
        daemon. Anywhere else it does not say no, it raises
        "can only test a child process" -- and that used to come out of
        stop_child() before it could escalate to SIGKILL. A daemon that
        ignores SIGTERM then stays behind, with everything it forked.
        So where we cannot ask the process object, we ask the pid.
        """
        try:
            return daemon.is_alive()
        except AssertionError:
            return stuff.check_pid(daemon.pid)

    def child_join(self, daemon, timeout):
        """ Wait for a child daemon to be gone, at most <timeout>.

        join() is as particular as is_alive() about who may call it, so
        the same way out: watch the pid instead.
        """
        try:
            daemon.join(timeout=timeout)
        except AssertionError:
            deadline = time.time() + timeout
            while time.time() < deadline:
                if not stuff.check_pid(daemon.pid):
                    return
                time.sleep(0.01)

    def stop_child(self, daemon_name):
        """ Stop child daemon. """
        # Get child daemon process.
        daemon = self.get_child(daemon_name)
        if not daemon:
            return
        log_msg = _("Waiting for child daemon '{daemon} ({pid})' to shutdown.", log=True)[1]
        log_msg = log_msg.format(daemon=daemon_name, pid=daemon.pid)
        self.logger.info(log_msg)
        # Send quit to child daemon.
        #self.comm_handler.send(recipient=daemon.name, command="quit")
        try:
            stuff.kill_pid(daemon.pid)
        except Exception as e:
            log_msg = _("Failed to send SIGTERM to daemon '{daemon} ({pid})': {error}", log=True)[1]
            log_msg = log_msg.format(daemon=daemon.name, pid=daemon.pid, error=e)
            self.logger.warning(log_msg)

        # Wait until we get 'down' response from child daemon or it dies.
        deadline = time.time() + DAEMON_TERMINATE_WAIT
        while self.child_is_alive(daemon):
            if time.time() >= deadline:
                log_msg = _("Child daemon '{daemon} ({pid})' ignored SIGTERM command. Sending SIGKILL.", log=True)[1]
                log_msg = log_msg.format(daemon=daemon_name, pid=daemon.pid)
                self.logger.warning(log_msg)
                try:
                    # signal=9, because this is where we stop asking.
                    # Without it kill_pid() defaults to SIGTERM and, with
                    # no kill_timeout, never escalates -- so the daemon
                    # got a second polite request while the log said we
                    # had killed it, and anything it left behind (a
                    # gunicorn of httpd's, say) stayed behind.
                    stuff.kill_pid(daemon.pid,
                                signal=9,
                                recursive=True,
                                timeout=DAEMON_KILL_WAIT)
                except Exception as e:
                    log_msg = _("Failed to send SIGKILL to daemon '{daemon} ({pid})': {error}", log=True)[1]
                    log_msg = log_msg.format(daemon=daemon.name, pid=daemon.pid, error=e)
                    self.logger.warning(log_msg)
                break

            time.sleep(0.01)

        # Join child daemon process. With a timeout: a SIGKILL that did
        # not take (a process stuck in the kernel) must not keep the
        # whole shutdown here for good.
        self.child_join(daemon, timeout=DAEMON_KILL_WAIT)
        if self.child_is_alive(daemon):
            log_msg = _("Child daemon '{daemon} ({pid})' is still alive after SIGKILL, giving up on it.", log=True)[1]
            log_msg = log_msg.format(daemon=daemon_name, pid=daemon.pid)
            self.logger.warning(log_msg)

        log_msg = _("Child daemon '{daemon}' shutdown succeeded.", log=True)[1]
        log_msg = log_msg.format(daemon=daemon_name)
        self.logger.info(log_msg)

    def get_orphan_childs(self):
        """ Child daemons that still run, found by their status files.

        The daemon handler process started them, and only it holds them
        in self.childs. Each daemon writes its PID into its status file.
        The process name is checked too: a PID of a daemon that is gone
        may have been handed out again.
        """
        orphans = []
        for daemon in reversed(KNOWN_DAEMONS):
            try:
                status_data = config.read_daemon_status(daemon)
            except Exception:
                continue
            try:
                pid = int(status_data['pid'])
            except Exception:
                continue
            if not stuff.check_pid(pid):
                continue
            proc_name = stuff.get_pid_name(pid)
            if not proc_name:
                continue
            if not proc_name.startswith(f"otpme-{daemon}"):
                continue
            orphans.append((daemon, pid))
        return orphans

    def stop_orphan_childs(self):
        """ Stop the child daemons a daemon handler process left. """
        orphans = self.get_orphan_childs()
        # All are asked at once and given DAEMON_TERMINATE_WAIT together:
        # one after the other that could be 30 seconds each.
        for daemon, pid in orphans:
            log_msg = _("Stopping orphan child daemon: {daemon} ({pid})", log=True)[1]
            log_msg = log_msg.format(daemon=daemon, pid=pid)
            self.logger.warning(log_msg)
            try:
                stuff.kill_pid(pid, signal=15)
            except Exception as e:
                log_msg = _("Failed to stop orphan child daemon: {daemon}: {error}", log=True)[1]
                log_msg = log_msg.format(daemon=daemon, error=e)
                self.logger.critical(log_msg)
        deadline = time.time() + DAEMON_TERMINATE_WAIT
        while time.time() < deadline:
            if not any(stuff.check_pid(pid) for _daemon, pid in orphans):
                return
            time.sleep(0.1)
        for daemon, pid in orphans:
            if not stuff.check_pid(pid):
                continue
            log_msg = _("Killing orphan child daemon: {daemon} ({pid})", log=True)[1]
            log_msg = log_msg.format(daemon=daemon, pid=pid)
            self.logger.critical(log_msg)
            try:
                stuff.kill_pid(pid, signal=9, recursive=True,
                            timeout=DAEMON_KILL_WAIT)
            except Exception as e:
                log_msg = _("Failed to kill orphan child daemon: {daemon}: {error}", log=True)[1]
                log_msg = log_msg.format(daemon=daemon, error=e)
                self.logger.critical(log_msg)

    def stop_all_childs(self):
        """ Stop all child daemons. """
        # Not self.daemons alone: ldapd and idled are started on demand
        # by clusterd (clusterd.start_ldapd()) and are not part of the
        # static list configure() builds. A daemon we hold a child entry
        # for has to be stopped, or it stays behind -- ldapd keeps its
        # LDAP port that way, and its listen sockets carry SO_REUSEPORT,
        # so the next one starts next to it instead of over it.
        stop_order = list(self.daemons)
        for daemon in self.childs:
            if daemon in stop_order:
                continue
            stop_order.append(daemon)
        for daemon in reversed(stop_order):
            # One that fails must not take the rest of the shutdown with
            # it: everything after it in the list would stay running.
            try:
                self.stop_child(daemon)
            except Exception as e:
                log_msg = _("Failed to stop child daemon: {daemon}: {error}", log=True)[1]
                log_msg = log_msg.format(daemon=daemon, error=e)
                self.logger.critical(log_msg, exc_info=True)

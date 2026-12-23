# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import sys
import stat
import time
import glob
import pydoc
import pprint
import datetime
import subprocess
import urllib.parse
#from prettytable import ALL
from prettytable import FRAME
from prettytable import HEADER
from prettytable import NONE
from prettytable import PrettyTable

try:
    import simdjson as json
except Exception:
    try:
        import ujson as json
    except Exception:
        import json

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import cli
from otpme.lib import oid
from otpme.lib import stuff
from otpme.lib import cache
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import otpme_pass
from otpme.lib import init_otpme
from otpme.lib import connections
from otpme.lib.help import get_help
from otpme.lib.messages import message
from otpme.lib.encoding.base import encode
from otpme.lib.messages import error_message
from otpme.lib.messages import colored_orange
from otpme.lib.register import register_module
from otpme.lib.debug import add_debug_decorators
from otpme.lib.compression.base import get_uncompressed_size

from otpme.lib.exceptions import *

add_decorators = False
if config.debug_level("method_calls") > 0:
    add_decorators = True
if config.debug_level("debug_timings") > 0:
    add_decorators = True
if add_decorators:
    add_debug_decorators()

# How often otpme-deploy results --watch asks for new results. confd
# reports a result as soon as the job is over, so this is how long a
# result waits to be seen, at most.
DEPLOY_WATCH_INTERVAL = 2

def on_a_terminal():
    """ Whether what we write goes to a terminal.

    What decides whether there is anything to page, and whether colour
    means anything. Asked here and not of the stream by whoever writes,
    because stdout can be replaced with something that is not a stream
    at all.
    """
    try:
        return sys.stdout.isatty()
    except Exception:
        return False

def page(text):
    """ Show text in the pager, with its colours intact.

    pydoc picks the pager and runs it with no options of its own, so on
    Debian that is "pager" (less) with nothing said to it, and less then
    prints the escape sequences instead of acting on them. Measured
    under a pty: "\\033[31m" arrived as ESC in reverse video followed by
    a literal "[31m", and a listing that says in colour which host
    failed read as a mess.

    less takes its own options from LESS, which is where -R goes. That
    reaches it whichever way pydoc gets there -- "pager", "less", or
    whatever PAGER says -- and it leaves the choice of pager to whoever
    made that choice.

    Not set where something already asks for raw output. The test is
    crude on purpose: the only thing a false match costs is leaving a
    value alone that already has an R in it, and that value is somebody
    else's anyway.
    """
    less = os.environ.get("LESS", "")
    if "R" not in less:
        os.environ['LESS'] = f"{less} -R".strip()
    pydoc.pager(text)

def parse_cert_fingerprint(value):
    """ The digest and the fingerprint of "join --check-site-cert".

    "sha256:<hex>", "sha1:<hex>" or the hex alone, which is sha256.
    Compared with what OTPmeClient computes, lowercase hex without
    colons, so the colons and the capitals of "openssl x509
    -fingerprint" are taken off. A value without the digest was
    ignored, and join asked instead.
    """
    if not value:
        return "sha256", None
    value = str(value).strip()
    digest = "sha256"
    prefix, sep, rest = value.partition(":")
    if sep and prefix.lower() in ("sha256", "sha1"):
        digest = prefix.lower()
        value = rest
    fingerprint = value.replace(":", "").lower()
    return digest, fingerprint

# Subcommands of otpme-pass that name an entry, see handle_pass_command().
PASS_LOCAL_SUBCOMMANDS = [
                        'add',
                        'change_entry',
                        'del_entry',
                        'show_password',
                        'clipboard',
                        ]

class CommandHandler(object):
    """ Handle OTPme commands. """
    def __init__(self, interactive=True):
        from otpme.lib.help import command_map
        #register_module("otpme.lib.connections")
        # Get logger.
        self.logger = config.logger
        self.mgmt_client = None
        self.command_map = command_map
        self.command = None
        self.subcommand = None
        self.help_command = None
        self.command_line = []
        # May hold users private key password.
        self.user_key_pass = None
        # May hold user password.
        self.user_password = None
        # May hold a password to decrypt some AES data (e.g. users private RSA key)
        self.user_aes_pass = None
        self.init_done = False
        self.interactive = interactive

    def __getattr__(self, name):
        """ Forward method call to OTPmeMgmtClient(). """
        try:
            attr = self.__getattribute__(name)
            return attr
        except AttributeError:
            pass
        def handler_function(*args, **kwargs):
            mgmt_client = self.get_mgmt_client()
            try:
                method = getattr(mgmt_client, name)
            except Exception:
                msg = f"Unknown method: {mgmt_client.__class__}: {name}"
                raise OTPmeException(msg) from None
            return method(*args, **kwargs)
        return handler_function

    def init(self, **kwargs):
        if self.init_done:
            return
        if not os.path.exists(config.uuid_file):
            return
        register_module('otpme.lib.trash')
        init_otpme(**kwargs)
        self.init_done = True

    def get_help(self, message="", command=None,
        subcommand=None, command_map=None):
        """ Handle help stuff. """
        if not command:
            command = self.help_command
        if not subcommand:
            subcommand = self.subcommand
        if not command_map:
            command_map = self.command_map

        help_msg = get_help(command=command,
                            subcommand=subcommand,
                            command_map=command_map)

        if message:
            help_msg = f"{help_msg}\n\n{message}"

        return help_msg

    def get_mgmt_client(self, username=None, password=None):
        """ Get OTPme management client connection. """
        from otpme.lib.classes.mgmt_client import OTPmeMgmtClient
        # In API and socket mode no login is required.
        if config.use_mgmtd_socket:
            if not config.use_api:
                login_status = self.get_login_status()
                if not login_status:
                    config.use_socket = True
        else:
            if not config.use_api and not config.use_socket:
                login_status = self.get_login_status()
                if not login_status:
                    raise OTPmeException(_("Not logged in."))

        # Return existing mgmt client.
        if self.mgmt_client:
            return self.mgmt_client

        login_data = {
                    config.realm : {
                                'username' : username,
                                'password' : password,
                                },
                    }
        self.mgmt_client = OTPmeMgmtClient(login_data=login_data,
                                        interactive=self.interactive,
                                        aes_pass=self.user_aes_pass)
        return self.mgmt_client

    def get_command_syntax(self, command, subcommand):
        """ Get command syntax. """
        try:
            command_syntax = self.command_map[command]['main'][subcommand]['cmd']
        except KeyError:
            mod_name = config.cli_object_type
            command_syntax = self.command_map[command][mod_name][subcommand]['cmd']
        return command_syntax

    def send_command(self, daemon="mgmtd", socket_uri=None, realm=None,
        site=None, command=None, subcommand=None, command_line=None,
        command_args=None, username=None, password=None, aes_pass=None,
        parse_command_syntax=True, object_list=None, interactive=None,
        timeout=30, client_type="CLIENT"):
        """ Send the given command to the given daemon.

        <realm> and <site> default to None, and not to config.realm and
        config.site: those were read when this module was imported,
        before the config knew them. None is what reached the daemon
        then, and authd takes the realm and site of the config for it.
        """
        if object_list is None:
            object_list = []
        if interactive is None:
            interactive = self.interactive

        if daemon == "hostd":
            daemon_conn = connections.get("hostd", interactive=interactive)
            status, \
            status_code, \
            response, \
            binary_data = daemon_conn.send(command, command_args=command_args)
            # A refusal of hostd (e.g. "Permission denied." to a user
            # that is not root) was printed as the answer of a command
            # that worked.
            if status is False:
                raise OTPmeException(response)
            return response

        if not command:
            command = self.command
        if not subcommand:
            subcommand = self.subcommand
        if not command_line:
            command_line = self.command_line
        if not command_args:
            command_args = self.command_args
        if not password:
            password = self.user_password
        if not aes_pass:
            aes_pass = self.user_aes_pass

        # FIXME: this should not be needed after we have migrated otpme.py to
        #        to be a Class().
        # Make sure we remove old job ID.
        try:
            command_args.pop('job_uuid')
        except Exception:
            pass

        if parse_command_syntax:
            if command not in self.command_map:
                msg = _("Unknown command: {command}")
                msg = msg.format(command=command)
                raise OTPmeException(msg)

            # Get command syntax.
            try:
                command_syntax = self.get_command_syntax(command, subcommand)
            except Exception as e:
                msg = _("Unknown command: {subcommand}")
                msg = msg.format(subcommand=subcommand)
                help_text = self.get_help(msg)
                raise OTPmeException(help_text) from e

            # Parse command line.
            try:
                object_cmd, \
                object_required, \
                object_list, \
                command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=command_line,
                                            command_args=command_args)
            except Exception as e:
                config.raise_exception()
                if str(e) == "help":
                    help_text = self.get_help()
                    raise OTPmeException(help_text) from e
                elif str(e) != "":
                    help_text = self.get_help(str(e))
                    raise OTPmeException(help_text) from e

            # Get default object if needed.
            if object_cmd and object_required and not object_list:
                if self.get_default_object:
                    object_list = self.get_default_object()
                else:
                    msg = _("Error: Please give {command}")
                    msg = msg.format(command=command)
                    help_text = self.get_help(msg)
                    raise OTPmeException(help_text)

        if not isinstance(object_list, list):
            object_list = [object_list]

        if daemon == "mgmtd":
            if config.use_api:
                username = config.system_user()
            elif config.use_socket:
                self.init(use_backend=False)

            # Get management client.
            mgmt_client = self.get_mgmt_client(username=username,
                                            password=password)
            status, \
            response = mgmt_client.send(command=command,
                                    subcommand=subcommand,
                                    command_args=command_args,
                                    object_list=object_list,
                                    client_type=client_type,
                                    realm=realm,
                                    site=site)
        elif daemon == "authd":
            # Get connection to authd.
            if realm is None:
                realm = config.realm
            if site is None:
                site = config.site

            conn_kwargs = {}
            if socket_uri is not None:
                conn_kwargs = {}
                conn_kwargs['use_ssl'] = False
                conn_kwargs['auto_auth'] = False
                conn_kwargs['timeout'] = timeout
                conn_kwargs['auto_preauth'] = False
                conn_kwargs['local_socket'] = True
                conn_kwargs['handle_host_auth'] = False
                conn_kwargs['handle_user_auth'] = False
                conn_kwargs['encrypt_session'] = False

            if username:
                conn_kwargs['username'] = username

            daemon_conn = connections.get("authd",
                                        realm=realm,
                                        site=site,
                                        socket_uri=socket_uri,
                                        interactive=interactive,
                                        **conn_kwargs)
            # Send auth request.
            log_msg = _("Sending authentication request...", log=True)[1]
            self.logger.debug(log_msg)
            status, \
            status_code, \
            response, \
            binary_data = daemon_conn.send(command, command_args)

            if status:
                auth_message = response['message']
                log_msg = _("Received authentication response: {auth_message}", log=True)[1]
                log_msg = log_msg.format(auth_message=auth_message)
                self.logger.debug(log_msg)

        elif daemon == "syncd":
            # Get connection to syncd.
            daemon_conn = connections.get("syncd",
                                        realm=realm,
                                        site=site,
                                        interactive=interactive)
            # Send request.
            try:
                log_msg = _("Sending request to syncd...", log=True)[1]
                self.logger.debug(log_msg)
                status, \
                status_code, \
                response, \
                binary_data = daemon_conn.send(command, command_args)

                log_msg = _("Received response: {response}", log=True)[1]
                log_msg = log_msg.format(response=response)
                self.logger.debug(log_msg)
            finally:
                # Close syncd connection.
                daemon_conn.close()

        # None means user aborted the action.
        if status is None:
            message = _("Command aborted")
            if response:
                message = _("Command aborted: {response}")
                message = message.format(response=response)
            raise OTPmeException(message)

        if status is False:
            if isinstance(response, dict):
                response = pprint.pformat(response)
            if isinstance(response, list):
                response = "\n".join(response)
            if config.debug_enabled:
                msg = f"Command failed: {command} {command} {command_args}"
                response = msg + "\n" + response
            raise OTPmeException(response)

        # Make sure we start pager (less) if result exceeds terminal size.
        #
        # Only where this is going to a terminal. There is nothing to
        # page into a pipe, and whoever reads it there wants the text --
        # which messages.message() then writes without the colours.
        if daemon == "mgmtd" and client_type == "CLIENT" and on_a_terminal():
            if config.use_pager is True:
                page(response)
                # Shown already, so it is not handed back to be shown
                # again: whoever called this prints what it returns.
                return
            elif config.use_pager == "auto":
                try:
                    lines = config.term_size['lines']
                    columns = config.term_size['columns']
                except Exception:
                    pass
                else:
                    if not isinstance(response, str):
                        response = pprint.pformat(response)
                    response_split = response.split("\n")
                    response_len = len(response_split)
                    for line in response_split:
                        line_len = len(line)
                        if line_len <= columns:
                            continue
                        line_lines = line_len / columns
                        response_len += line_lines
                    if response_len > lines:
                        page(response)
                        return

        return response

    def get_user_key_mode(self, username):
        # Make sure we have our realm set.
        self.init()
        # Get user site.
        hostd_conn = connections.get("hostd")
        user_site = hostd_conn.get_user_site(username)
        # Get mgmtd connection to users site.
        if config.use_mgmtd_socket:
            if not config.use_api:
                login_status = self.get_login_status()
                if not login_status:
                    config.use_socket = True
        key_mode = self.get_key_mode(username, site=user_site)
        return key_mode
        #conn_kwargs = {}
        #conn_kwargs['use_agent'] = True
        #conn_kwargs['auto_auth'] = False
        #conn_kwargs['auto_preauth'] = False
        #if config.use_socket:
        #    conn_kwargs['use_agent'] = False
        #    conn_kwargs['use_ssl'] = False
        #    conn_kwargs['local_socket'] = True
        #    conn_kwargs['handle_host_auth'] = False
        #    conn_kwargs['handle_user_auth'] = False
        #    conn_kwargs['encrypt_session'] = False
        #    conn_kwargs['socket_uri'] = config.mgmtd_socket_path

        #mgmtd_conn = connections.get(daemon="mgmtd",
        #                            realm=config.realm,
        #                            site=user_site,
        #                            **conn_kwargs)
        ## Get key mode of users private key (server or client).
        #key_mode = mgmtd_conn.get_key_mode(username)
        #return key_mode

    def get_user_sign_key_type(self, username):
        # Make sure we have our realm set.
        self.init()
        # Get user site.
        hostd_conn = connections.get("hostd")
        user_site = hostd_conn.get_user_site(username)
        # Get mgmtd connection to users site.
        if config.use_mgmtd_socket:
            if not config.use_api:
                login_status = self.get_login_status()
                if not login_status:
                    config.use_socket = True
        sign_key_type = self.get_sign_key_type(username, site=user_site)
        return sign_key_type
        #conn_kwargs = {}
        #conn_kwargs['use_agent'] = True
        #conn_kwargs['auto_auth'] = False
        #conn_kwargs['auto_preauth'] = False
        #if config.use_socket:
        #    conn_kwargs['use_agent'] = False
        #    conn_kwargs['use_ssl'] = False
        #    conn_kwargs['local_socket'] = True
        #    conn_kwargs['handle_host_auth'] = False
        #    conn_kwargs['handle_user_auth'] = False
        #    conn_kwargs['encrypt_session'] = False
        #    conn_kwargs['socket_uri'] = config.mgmtd_socket_path

        #mgmtd_conn = connections.get(daemon="mgmtd",
        #                            realm=config.realm,
        #                            site=user_site,
        #                            **conn_kwargs)
        ## Get key mode of users private key (server or client).
        #sign_key_type = mgmtd_conn.get_sign_key_type(username)
        #return sign_key_type

    def get_user_enc_key_type(self, username):
        # Make sure we have our realm set.
        self.init()
        # Get user site.
        hostd_conn = connections.get("hostd")
        user_site = hostd_conn.get_user_site(username)
        # Get mgmtd connection to users site.
        if config.use_mgmtd_socket:
            if not config.use_api:
                login_status = self.get_login_status()
                if not login_status:
                    config.use_socket = True
        enc_key_type = self.get_enc_key_type(username, site=user_site)
        return enc_key_type
        #conn_kwargs = {}
        #conn_kwargs['use_agent'] = True
        #conn_kwargs['auto_auth'] = False
        #conn_kwargs['auto_preauth'] = False
        #if config.use_socket:
        #    conn_kwargs['use_agent'] = False
        #    conn_kwargs['use_ssl'] = False
        #    conn_kwargs['local_socket'] = True
        #    conn_kwargs['handle_host_auth'] = False
        #    conn_kwargs['handle_user_auth'] = False
        #    conn_kwargs['encrypt_session'] = False
        #    conn_kwargs['socket_uri'] = config.mgmtd_socket_path

        #mgmtd_conn = connections.get(daemon="mgmtd",
        #                            realm=config.realm,
        #                            site=user_site,
        #                            **conn_kwargs)
        ## Get key mode of users private key (server or client).
        #enc_key_type = mgmtd_conn.get_enc_key_type(username)
        #return enc_key_type

    def get_user_key_script_path(self, username, **kwargs):
        # Make sure we have our realm set.
        self.init()
        # Get user site.
        hostd_conn = connections.get("hostd")
        user_site = hostd_conn.get_user_site(username)
        # Get mgmtd connection to users site.
        if config.use_mgmtd_socket:
            if not config.use_api:
                login_status = self.get_login_status()
                if not login_status:
                    config.use_socket = True
        script_path, \
        script_opts = self.get_key_script_path(username=username,
                                            site=user_site, **kwargs)
        return script_path, script_opts
        #conn_kwargs = {}
        #conn_kwargs['use_agent'] = True
        #conn_kwargs['auto_auth'] = False
        #conn_kwargs['auto_preauth'] = False
        #if config.use_socket:
        #    conn_kwargs['use_agent'] = False
        #    conn_kwargs['use_ssl'] = False
        #    conn_kwargs['local_socket'] = True
        #    conn_kwargs['handle_host_auth'] = False
        #    conn_kwargs['handle_user_auth'] = False
        #    conn_kwargs['encrypt_session'] = False
        #    conn_kwargs['socket_uri'] = config.mgmtd_socket_path

        #mgmtd_conn = connections.get(daemon="mgmtd",
        #                            realm=config.realm,
        #                            site=user_site,
        #                            **conn_kwargs)
        #script_path, \
        #script_opts = mgmtd_conn.get_key_script_path(username=username, **kwargs)
        #return script_path, script_opts

    def get_script_sign(self, script_path, username=None, realm=None, site=None, **kwargs):
        # Make sure we have our realm set.
        self.init()
        if realm is None:
            realm = config.realm
        if site is None:
            site = config.site
        # Get user site.
        if username:
            hostd_conn = connections.get("hostd")
            site = hostd_conn.get_user_site(username)
        # Get mgmtd connection to users site.
        if config.use_mgmtd_socket:
            if not config.use_api:
                login_status = self.get_login_status()
                if not login_status:
                    if site == config.site:
                        config.use_socket = True
        script_signs = self.get_script_signatures(script_path=script_path,
                                                    site=site, **kwargs)
        return script_signs
        #conn_kwargs = {}
        #conn_kwargs['use_agent'] = True
        #conn_kwargs['auto_auth'] = False
        #conn_kwargs['auto_preauth'] = False
        #if config.use_socket:
        #    conn_kwargs['use_agent'] = False
        #    conn_kwargs['use_ssl'] = False
        #    conn_kwargs['local_socket'] = True
        #    conn_kwargs['handle_host_auth'] = False
        #    conn_kwargs['handle_user_auth'] = False
        #    conn_kwargs['encrypt_session'] = False
        #    conn_kwargs['socket_uri'] = config.mgmtd_socket_path

        #mgmtd_conn = connections.get(daemon="mgmtd",
        #                            realm=realm,
        #                            site=site,
        #                            **conn_kwargs)
        #script_signs = mgmtd_conn.get_script_signatures(script_path=script_path, **kwargs)
        #return script_signs

    def handle_command(self, command, command_line, client_type="CLIENT"):
        """ Handle given command. """
        register_module("otpme.lib.protocols.otpme_client")
        if config.use_api:
            # We need to register controld to get e.g. config.daemon_shutdown.
            register_module("otpme.lib.daemon.controld")
            register_module("otpme.lib.policy.autodisable.autodisable")
        # Add newline to command output?
        self.newline = True
        # Command args we send to the server.
        self.command_args = {}
        # Can hold function to get default object if none was given.
        self.get_default_object = None

        # command_line is list(sys.argv) and may carry cleartext secrets
        # (e.g. `otpme-user add alice --password X`, `otpme-resolver
        # login_password <r> <pw>`). Routing this through self.logger
        # would persist it -- daemon-mode logging defaults to a file
        # under /var/log/otpme/, and syslog handlers ship lines off the
        # host entirely. We bypass the logger here and write to the
        # invoker's stderr only when --debug is enabled, so the dump
        # stays in the CLI session that already has the cleartext.
        if config.debug_enabled:
            print(f"Processing command: {command}: {command_line}",
                  file=sys.stderr)

        try:
            need_command = self.command_map[command][config.cli_object_type]['_need_command']
        except KeyError:
            try:
                need_command = self.command_map[command]['main']['_need_command']
            except KeyError:
                need_command = False

        subcommand = None
        if need_command:
            # Try to get command name from command line.
            try:
                subcommand = command_line.pop(0)
            except Exception:
                pass

        # Set commands to be re-used in other methods.
        self.command = command
        if self.help_command is None:
            self.help_command = command
        self.subcommand = subcommand
        self.command_line = command_line

        # Start get-auth-keys before doing other stuff (e.g. get login user).
        if command == "get-authorized-keys":
            try:
                username = command_line[0]
            except Exception:
                return self.get_help()
            return self.get_authorized_keys(username)

        if command == "controld":
            register_module('otpme.lib.daemon.controld')
            return self.handle_daemon_command(command_line, command, subcommand)

        if command == "agent":
            return self.handle_agent_command(subcommand)

        if command == "tool" and subcommand == "detect_smartcard":
            return self.handle_smartcard_detection(command, subcommand)

        if command == "mount":
            return self.handle_mount(command_line)

        if command == "shell":
            return self.handle_shell(command_line)

        # Get password from stdin if --stdin-pass was given.
        if config.read_stdin_pass:
            self.user_password = config.stdin_pass
        else:
            self.user_password = None

        # Init realm.
        if command == "realm" and subcommand == "init":
            from otpme.lib import multiprocessing
            from otpme.lib.register import register_modules
            # Register modules.
            register_modules()
            # We need to do a realm init in API mode.
            config.use_api = True
            # Mark ongoing realm init.
            config.realm_init = True
            # Disable locking on realm init.
            config.locking_enabled = False
            # Make sure index is ready. A socket dir that is left over
            # makes it look available while there is no DB, see
            # postgres.exists().
            _index = config.get_index_module()
            if not _index.is_available() or not _index.exists():
                _index.command("init")
            if not _index.status():
                _index.start()
            # Make sure cache is started.
            _cache = config.get_cache_module()
            if not _cache.status():
                _cache.start()
            init_otpme()
            # Create shared dicts/lists.
            multiprocessing.create_shared_objects()
            # Enable cache.
            cache.init()
            cache.enable()
            return self.send_command(daemon="mgmtd")

        # Init backend in API mode.
        if config.use_api:
            _index = config.get_index_module()
            if _index.need_start:
                if not _index.status():
                    msg = "Index not started."
                    raise OTPmeException(msg)
            _cache = config.get_cache_module()
            if not _cache.status():
                msg = "Cache not started."
                raise OTPmeException(msg)

            #from otpme.lib.register import register_modules
            #register_modules()

            #register_module('otpme.lib.host')
            #register_module('otpme.lib.cache')
            #register_module('otpme.lib.multiprocessing')
            #register_module('otpme.lib.classes.user')
            #register_module('otpme.lib.classes.token')
            #register_module('otpme.lib.token.u2f.u2f')
            #register_module('otpme.lib.token.otp_push.otp_push')
            #register_module('otpme.lib.token.password.password')
            #register_module('otpme.lib.daemon.backupd')
            #register_module('otpme.lib.daemon.clusterd')
            # Enable cache.
            cache.init()
            cache.enable()

            if not (command == "realm" and subcommand == "init"):
                self.init(use_backend=True)

            register_module("otpme.lib.protocols.server")
            register_module("otpme.lib.classes.data_objects.otpme_job")

            if command == "token":
                register_module('otpme.lib.classes.token')
                #register_module('otpme.lib.classes.role')
                register_module('otpme.lib.token')
                register_module('otpme.lib.cli.token')
            if command == "realm":
                register_module("otpme.lib.classes.realm")
                register_module("otpme.lib.cli.realm")
            if command == "site":
                register_module("otpme.lib.classes.site")
                register_module("otpme.lib.cli.site")
                register_module('otpme.lib.token')
            if command == "unit":
                register_module("otpme.lib.classes.unit")
                register_module("otpme.lib.cli.unit")
            if command == "ca":
                register_module("otpme.lib.classes.ca")
                register_module("otpme.lib.cli.ca")
            if command == "node":
                register_module("otpme.lib.classes.node")
                register_module("otpme.lib.cli.node")
            if command == "host":
                register_module("otpme.lib.classes.host")
                register_module("otpme.lib.cli.host")
            if command == "user":
                register_module("otpme.lib.classes.user")
                register_module("otpme.lib.cli.user")
                register_module('otpme.lib.token')
            if command == "group":
                register_module("otpme.lib.classes.group")
                register_module("otpme.lib.cli.group")
            if command == "client":
                register_module("otpme.lib.classes.client")
                register_module("otpme.lib.cli.client")
            if command == "role":
                register_module("otpme.lib.classes.role")
                register_module("otpme.lib.cli.role")
            if command == "script":
                register_module('otpme.lib.classes.script')
                register_module('otpme.lib.cli.script')
            if command == "policy":
                from otpme.lib.register import register_modules
                # Register modules.
                register_modules()
                #register_module("otpme.lib.classes.policy")
                #register_module("otpme.lib.cli.policy")
            if command == "accessgroup":
                register_module("otpme.lib.classes.accessgroup")
                register_module("otpme.lib.cli.accessgroup")
            if command == "resolver":
                register_module("otpme.lib.classes.resolver")
                register_module("otpme.lib.cli.resolver")
            if command == "dictionary":
                register_module("otpme.lib.classes.dictionary")
                register_module("otpme.lib.cli.dictionary")
            if command == "share":
                register_module('otpme.lib.classes.share')
                register_module('otpme.lib.cli.share')
            if command == "pool":
                register_module('otpme.lib.classes.pool')
                register_module('otpme.lib.cli.pool')
            if command == "device":
                register_module('otpme.lib.classes.device')
                register_module('otpme.lib.cli.device')
            if command == "scope":
                register_module('otpme.lib.classes.scope')
                register_module('otpme.lib.cli.scope')
            if command == "vlan":
                register_module('otpme.lib.classes.vlan')
                register_module('otpme.lib.cli.vlan')
            if command == "aclgroup":
                register_module('otpme.lib.classes.aclgroup')
                register_module('otpme.lib.cli.aclgroup')
            if command == "swbundle":
                register_module('otpme.lib.classes.swbundle')
                register_module('otpme.lib.cli.swbundle')
            if command == "pass":
                register_module('otpme.lib.classes.otpme_password')
                register_module('otpme.lib.cli.otpme_password')
                # The password signers of this host are users or roles,
                # and reading them parses their OIDs (signing.py).
                register_module('otpme.lib.classes.user')
                register_module('otpme.lib.classes.role')

            if subcommand == "show":
                register_module("otpme.lib.cli")

            if subcommand == "config":
                register_module('otpme.lib.token.fido2.fido2')

            if subcommand == "add_acl":
                from otpme.lib.register import register_modules
                register_modules()

            # Handle post object registration stuff.
            config.handle_post_object_registration()
            # Handle post base object registration stuff.
            config.handle_post_base_object_registration()

            # Re-init backend after module registration.
            init_file_dir_perms = False
            if config.realm_init:
                init_file_dir_perms = True
            backend.init(init_file_dir_perms=init_file_dir_perms)

        if self.command == "ca":
            if self.subcommand == "create_client_cert":
                return self.handle_cert_command(command, subcommand, command_line)

        if self.command == "auth":
            return self.handle_auth_command(command, subcommand, command_line)

        if command == "cluster":
            if subcommand == "status":
                register_module("otpme.lib.daemon.controld")
                return self.handle_cluster_status(command, subcommand)

            if subcommand == "required_votes":
                try:
                    command_syntax = self.get_command_syntax(command, subcommand)
                except Exception:
                    msg = _("Unknown command: {subcommand}")
                    msg = msg.format(subcommand=subcommand)
                    return self.get_help(msg)
                object_cmd, \
                object_required, \
                object_identifier, \
                command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=command_line,
                                            command_args=self.command_args)
                try:
                    required_votes = command_args['required_votes']
                except KeyError:
                    msg = _("Missing required votes: {subcommand}")
                    msg = msg.format(subcommand=subcommand)
                    return self.get_help(msg)
                return self.handle_required_votes(required_votes)

            if subcommand == "master_failover":
                try:
                    command_syntax = self.get_command_syntax(command, subcommand)
                except Exception:
                    msg = _("Unknown command: {subcommand}")
                    msg = msg.format(subcommand=subcommand)
                    return self.get_help(msg)
                object_cmd, \
                object_required, \
                object_identifier, \
                command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=command_line,
                                            command_args=self.command_args)
                try:
                    random_node = command_args['random_node']
                except KeyError:
                    random_node = False
                try:
                    new_master = command_args['new_master_node']
                except KeyError:
                    new_master = False
                try:
                    wait = command_args['wait']
                except KeyError:
                    wait = False
                return self.handle_master_failover(new_master=new_master,
                                                    random_node=random_node,
                                                    wait=wait)

        # For some commands make sure debug log goes to stderr and not to
        # stdout. (e.g. a signature)
        if command == "tool" or command == "user":
            if subcommand == "sign" \
            or subcommand == "verify" \
            or subcommand == "encrypt" \
            or subcommand == "decrypt":
                register_module("otpme.lib.classes")
                self.logger = config.setup_logger(stderr_log=True,
                                        existing_logger=config.logger)

        if command == "script":
            if subcommand == "sign" \
            or subcommand == "verify":
                from otpme.lib.register import register_modules
                register_modules()
                #self.init(use_backend=True)

        if command == "tool":
            return self.handle_tool_command(command, subcommand, command_line)

        if command == "trash":
            return self.handle_trash_command(command, subcommand, command_line)

        if command == "deploy":
            return self.handle_deploy_command(command, subcommand, command_line,
                                            client_type=client_type)

        if command == "inventory":
            return self.handle_inventory_command(command, subcommand, command_line)

        if command == "backup":
            return self.handle_backup_command(command, subcommand, command_line)

        if command == "pinentry":
            self.start_pinentry()
            return ""

        if config.cli_object_type != "main":
            object_type = f"{command}_type"
            self.command_args[object_type] = config.cli_object_type

        if command == "user" and subcommand in ("dump_sign_key",
                                                 "dump_encrypt_key"):
            return self.handle_user_dump_key_command(command, subcommand)

        if command == "user" and subcommand == "get_enc_key_type":
            return self.handle_enc_key_type_command(command, subcommand)

        # Resync login token if none is given.
        if command == "token" and subcommand == "resync":
            return self.handle_token_resync_command()

        if command == "token" and subcommand == "deploy":
            return self.handle_token_deploy_command()

        # When changing password of users RSA key we may need to read
        # old and new password from stdin.
        if command == "user" and subcommand == "key_pass":
            return self.handle_user_key_pass_command(command, subcommand)

        # When editing a script we need to dump it to a local file first.
        if subcommand == "info":
            return self.handle_info_edit_command(command, subcommand, self.command_line)

        # When editing a script we need to dump it to a local file first.
        if command == "script" and subcommand == "edit":
            return self.handle_script_edit_command(command, subcommand)

        # When generating users RSA keys on server side we may have to read
        # key password from stdin.
        if command == "user" and subcommand == "gen_keys" \
        and "--server" in self.command_line:
            if config.read_stdin_pass:
                msg = _("--stdin-pass option conflicts with global option.")
                raise OTPmeException(msg)
            if "--stdin-pass" in self.command_line:
                # Get password from stdin if given.
                try:
                    # When a user is configured for key_mode=server the private
                    # key might be encrypted with a passphrase (AES).
                    self.user_aes_pass = stuff.read_pass_from_stdin()
                except Exception:
                    pass

        # When generating users RSA keys on server side we may have to read
        # key password from stdin.
        if command == "user" and subcommand in ("import_sign_key",
                                                 "import_encrypt_key"):
            if config.read_stdin_pass:
                msg = _("--stdin-key option conflicts with global --stdin-pass option.")
                raise OTPmeException(msg)
            private_key = None
            if "--stdin-key" in self.command_line:
                # Get private key from stdin if given.
                try:
                    private_key = sys.stdin.read()
                except Exception as e:
                    msg = f"Failed to read private key from stdin: {e}"
                    raise OTPmeException(msg) from e
                if "--server" in self.command_line:
                    self.command_args = { 'private_key' : private_key }
            if "--server" not in self.command_line:
                return self.handle_user_key_import(command, subcommand, private_key)

        # When signing data and the signing key is on server we may have to read
        # the key password from stdin.
        if command == "user" and subcommand == "sign_data":
            if "--stdin-pass" in self.command_line:
                if "--stdin-data" in self.command_line:
                    msg = _("--stdin-pass option conflicts with --stdin-data option.")
                    raise OTPmeException(msg)
                if config.read_stdin_pass:
                    msg = _("--stdin-pass option conflicts with global option.")
                    raise OTPmeException(msg)
                # Get password from stdin if given.
                try:
                    # When a user is configured for key_mode=server the private
                    # key might be encrypted with a passphrase (AES).
                    self.user_aes_pass = stuff.read_pass_from_stdin()
                except Exception:
                    pass
            if "--stdin-data" in self.command_line:
                # Get data to sign from stdin if given.
                try:
                    data = sys.stdin.read()
                except Exception as e:
                    msg = f"Failed to read sign data from stdin: {e}"
                    raise OTPmeException(msg) from e
                self.command_args = {'data' : data}

        # Generating the users certificate signing request needs some
        # local action (e.g. calling key script) which is done below.
        if command == "user" and subcommand == "gen_csr":
            return self.handle_user_gen_csr_command(command, subcommand)

        # When adding a script we need to send the given script base64 encoded.
        if command == "script" and subcommand == "add":
            return self.handle_script_add_command(command, subcommand)

        # When signing data with a server side RSA key we may need to read the
        # key password from stdin.
        if command == "user" \
        and subcommand == "sign" \
        or subcommand == "encrypt" \
        or subcommand == "decrypt":
            if "--stdin-pass" in self.command_line:
                if config.read_stdin_pass:
                    msg = _("--stdin-pass option conflicts with global option.")
                    raise OTPmeException(msg)
                if "--stdin-data" in self.command_line:
                    msg = _("--stdin-pass option conflicts with --stdin-data option.")
                    raise OTPmeException(msg)
                # Get password from stdin if given.
                try:
                    # When a user is configured for key_mode=server the private
                    # key might be encrypted with a passphrase (AES).
                    self.user_aes_pass = stuff.read_pass_from_stdin()
                except Exception:
                    pass
            if "--stdin-data" in self.command_line:
                # Get data to sign from stdin if given.
                try:
                    data = sys.stdin.read()
                except Exception as e:
                    msg = f"Failed to read data from stdin: {e}"
                    raise OTPmeException(msg) from e
                self.command_args = {'data' : data}

        if command == "dictionary" and subcommand == "word_import":
            self.handle_dictionary_word_import_command(command, subcommand)

        if command == "dictionary" and subcommand == "word_learning":
            self.handle_dictionary_word_learning_command(command, subcommand)

        # Only what this host keeps of the passwords, no node asked.
        # A copy of the command line, because parsing it empties it:
        # once sent, there is nothing left to read offline.
        pass_command_line = list(self.command_line or [])
        if command == "pass" and "--offline" in pass_command_line:
            return self.handle_pass_offline(subcommand, pass_command_line)

        # The entry of a password stays on the client, see
        # otpme.lib.pass_crypt.
        if (command == "pass" and subcommand in PASS_LOCAL_SUBCOMMANDS) \
        or subcommand == "show_password":
            try:
                return self.handle_pass_command(command, subcommand,
                                                client_type=client_type)
            except (ConnectionError, ConnectionTimeout) as e:
                if command != "pass":
                    raise
                return self.handle_pass_offline(subcommand,
                                                pass_command_line,
                                                error=e)

        # Rewrite "token add" command to "user add_token". This is a workaround
        # to be backward compatible with OTPme commands before v0.3 handling
        # this in mgmtd would make things much more complicated.
        if command == "token" and (subcommand == "add" or subcommand == "del"):
            return self.handle_token_add_del_command(command, subcommand)

        # Send command.
        login_user = config.login_user
        try:
            result = self.send_command(daemon="mgmtd",
                                    username=login_user,
                                    client_type=client_type)
            status = True
        except (ConnectionError, ConnectionTimeout) as e:
            # What a host keeps of the passwords, see otpme.lib.pass_cache.
            if command != "pass":
                raise
            return self.handle_pass_offline(subcommand,
                                            pass_command_line,
                                            error=e)
        except OTPmeException as e:
            status = False
            result = str(e)
            config.raise_exception()

        # Do not add newline when exporting data.
        if command == "export" \
        or command == "dump_cert" \
        or command == "dump_sign_key" \
        or command == "dump_encrypt_key" \
        or command == "dump_ca_chain" \
        or command == "dump_ca_data" \
        or command == "dump_crl":
            if status:
                self.newline = False

        # Make sure no additional newline is printed at end of script dump.
        if command == "script" and subcommand == "dump":
            if status:
                self.newline = False

        if not status:
            config.raise_exception()
            raise OTPmeException(result)

        # Make sure we sync objects after add/del.
        if subcommand == "add" or subcommand == "del":
            # We sync objects on non-node hosts on object add/del.
            #init_otpme()
            self.init()
            if config.host_data['type'] == "host":
                self.start_sync(sync_type="objects")

        return result

    def handle_agent_command(self, subcommand):
        """ Handle agent command. """
        # Create otpme-agent instance
        from otpme.lib.classes.otpme_agent import OTPmeAgent
        otpme_agent = OTPmeAgent()

        if subcommand == "start":
            otpme_agent.start()
            return ""

        if subcommand == "stop":
            if not otpme_agent.stop():
                raise OTPmeException()
            return ""

        if subcommand == "kill":
            if not otpme_agent.kill():
                raise OTPmeException()
            return ""

        if subcommand == "restart":
            otpme_agent.restart()
            return ""

        if subcommand == "reload":
            otpme_agent.reload()
            return ""

        if subcommand == "status":
            if not otpme_agent.status()[0]:
                raise OTPmeException()
            return ""

        msg = _("Unknown command: {subcommand}")
        msg = msg.format(subcommand=subcommand)
        return self.get_help(msg)

    def handle_daemon_command(self, command_line, command, subcommand):
        """ Handle daemon command. """
        from otpme.lib.daemon.controld import KNOWN_DAEMONS
        from otpme.lib.daemon.controld import ControlDaemon
        from otpme.lib.daemon.controld import send_daemon_command
        control_daemon = ControlDaemon(config.controld_pidfile)
        ## Init cache.
        #cache.init()
        #cache.enable()

        def check_daemon_command(daemon):
            """ A command for one daemon goes into the queue of controld
            and gets no answer. Without a running controld it would
            wait there for the next start, and a name controld does not
            know it drops -- both with exit code 0. """
            if daemon not in KNOWN_DAEMONS:
                msg = _("Unknown daemon: {daemon}")
                msg = msg.format(daemon=daemon)
                raise OTPmeException(msg)
            if not control_daemon.status(quiet=True)[0]:
                msg = _("otpme-controld is not running.")
                raise OTPmeException(msg)

        if subcommand == "start":
            control_daemon.start()
            return ""

        if subcommand == "stop":
            # Get command syntax.
            try:
                command_syntax = self.get_command_syntax(command, subcommand)
            except Exception:
                msg = _("Unknown command: {subcommand}")
                msg = msg.format(subcommand=subcommand)
                return self.get_help(msg)

            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(command_syntax=command_syntax,
                                        command_line=command_line,
                                        command_args=self.command_args)
            try:
                kill = command_args['kill']
            except Exception:
                kill = False

            try:
                timeout = int(command_args['timeout'])
            except Exception:
                timeout = 60

            if not control_daemon.stop(timeout=timeout, kill=kill):
                raise OTPmeException()
            return ""

        if subcommand == "restart":
            try:
                daemon = command_line[0]
            except IndexError:
                daemon = None
            if daemon:
                check_daemon_command(daemon)
                send_daemon_command(daemon=daemon, command="restart")
            else:
                control_daemon.restart()
            return ""

        if subcommand == "reload":
            try:
                daemon = command_line[0]
            except IndexError:
                daemon = None
            if daemon:
                check_daemon_command(daemon)
                send_daemon_command(daemon=daemon, command="reload")
            else:
                control_daemon.reload()
            return ""

        if subcommand == "status":
            if not control_daemon.status()[0]:
                raise OTPmeException()
            return ""

        msg = _("Unknown command: {subcommand}")
        msg = msg.format(subcommand=subcommand)
        return self.get_help(msg)

    def do_backup(self, backup_dir):
        from otpme.lib import backup
        from otpme.lib import backend
        from otpme.lib import filetools
        self.init()
        backend.init()
        def get_backup_filename(object_id):
            object_type = object_id.object_type
            backup_attributes = config.get_backup_attributes(object_type)
            backup_filename = []
            for x in backup_attributes:
                x_attr = getattr(object_id, x)
                x_attr = x_attr.replace("/", "+")
                backup_filename.append(x_attr)
            backup_filename = "+".join(backup_filename)
            return backup_filename

        # The names of users, hosts, tokens... are nobody else's business.
        if not os.path.exists(backup_dir):
            os.mkdir(backup_dir, 0o700)

        backup_time = datetime.datetime.now().strftime("%Y-%m-%d_%H:%M:%S")
        backup_revision_dir = os.path.join(backup_dir, backup_time)
        if not os.path.exists(backup_revision_dir):
            os.mkdir(backup_revision_dir, 0o700)

        done = 0
        failures = []
        for object_type in config.object_add_order:
            result = backend.search(object_type=object_type,
                                    attribute="uuid",
                                    value="*",
                                    return_type="oid")
            backup_dir = os.path.join(backup_revision_dir, object_type)
            if not os.path.exists(backup_dir):
                os.mkdir(backup_dir, 0o700)
            for x_oid in result:
                backup_file_name = get_backup_filename(x_oid)
                backup_file_name = f"{backup_file_name}.json"
                backup_file = os.path.join(backup_dir, backup_file_name)
                msg = _("Backing up: {object_id}")
                msg = msg.format(object_id=x_oid)
                message(msg)
                try:
                    backup_data = backup.backup_object(x_oid)
                    filetools.create_file(path=backup_file, content=backup_data)
                except Exception as e:
                    msg = _("Failed to backup object: {object_id}: {error}")
                    msg = msg.format(object_id=x_oid, error=e)
                    error_message(msg)
                    failures.append(msg)
                    continue
                done += 1
        msg = _("Backed up {count} object(s), {failed} failed.")
        msg = msg.format(count=done, failed=len(failures))
        if not failures:
            return msg
        # An error at the end, so a cron job sees that something is
        # missing in the backup.
        lines = [msg, _("Failed:")]
        lines += [f"  {x}" for x in failures]
        raise OTPmeException("\n".join(lines))

    def full_restore(self, restore_dir):
        from otpme.lib import nsscache
        from otpme.lib import filetools
        _index = config.get_index_module()
        if not _index.is_available() or not _index.exists():
            _index.command("init")
        backend.init(init_file_dir_perms=True)
        done = 0
        failed_restores = []
        for object_type in config.object_add_order:
            x_restore_order = {}
            x_restore_dir = os.path.join(restore_dir, object_type)
            # A backup from before this object type was there.
            if not os.path.isdir(x_restore_dir):
                msg = _("Not in the backup, skipped: {object_type}")
                msg = msg.format(object_type=object_type)
                message(msg)
                continue
            for x_filename in sorted(os.listdir(x_restore_dir)):
                x_file = os.path.join(x_restore_dir, x_filename)
                file_content = filetools.read_file(x_file)
                object_data = json.loads(file_content)
                x_oid = object_data['object_id']
                x_oid = oid.get(x_oid)
                x_oc = object_data['object_config']
                x_uuid = object_data['object_uuid']
                x_last_used = object_data['last_used']
                x_path_len = len(x_oid.path.split("/"))
                x_restore_order[x_oid] = {}
                x_restore_order[x_oid]['object_uuid'] = x_uuid
                x_restore_order[x_oid]['object_config'] = x_oc
                x_restore_order[x_oid]['path_len'] = x_path_len
                x_restore_order[x_oid]['last_used'] = x_last_used

            x_sort = lambda x: x_restore_order[x]['path_len']
            x_restore_order_sorted = sorted(x_restore_order, key=x_sort)
            for x_oid in x_restore_order_sorted:
                msg = _("Restoring: {object_id}")
                msg = msg.format(object_id=x_oid)
                message(msg)
                x_oc = x_restore_order[x_oid]['object_config']
                x_uuid = x_restore_order[x_oid]['object_uuid']
                x_last_used = x_restore_order[x_oid]['last_used']
                # LDIF and ACLs as well: for an object that is there
                # already they are not built on their own.
                try:
                    backend.write_config(object_id=x_oid,
                                        object_config=x_oc,
                                        full_index_update=True,
                                        full_data_update=True,
                                        full_ldif_update=True,
                                        full_acl_update=True,
                                        encrypt=False)
                except Exception as e:
                    msg = _("Failed to restore object: {object_id}: {e}")
                    msg = msg.format(object_id=x_oid, e=e)
                    error_message(msg)
                    failed_restores.append(msg)
                else:
                    backend.set_last_used(x_oid, x_uuid, x_last_used)
                    done += 1
        msg = _("Creating DB indexes...")
        message(msg)
        _index.command("create_db_indices")
        # Make sure cache is started.
        _cache = config.get_cache_module()
        if not _cache.status():
            _cache.start()
        self.init()
        my_site = backend.get_object(object_type="site", uuid=config.site_uuid)
        master_site = my_site.get_master_site()
        nsscache.update(config.realm, config.site)
        nsscache.update(config.realm, master_site.name)
        # Enable nsscache symlinks.
        nsscache.enable()
        msg = _("Restored {count} object(s), {failed} failed.")
        msg = msg.format(count=done, failed=len(failed_restores))
        if not failed_restores:
            return msg
        lines = [msg, _("Failed:")]
        lines += [f"  {x}" for x in failed_restores]
        raise OTPmeException("\n".join(lines))

    def restore_object(self, restore_file):
        from otpme.lib import filetools
        register_module("otpme.lib.backup")
        backend.init()
        self.init()
        file_content = filetools.read_file(restore_file)
        object_data = json.loads(file_content)
        command_args = {}
        command_args['object_data'] = object_data
        mgmt_client = self.get_mgmt_client()
        command = "backend"
        command_args['subcommand'] = "restore"
        status, \
        response = mgmt_client.send_command(command=command,
                                    command_args=command_args,
                                    client_type="CLIENT")
        if status is False:
            raise OTPmeException(response)
        return response

    def remove_old_backups(self, backup_dir, older_than, dry_run=False):
        import shutil
        from datetime import datetime
        from datetime import timedelta
        from otpme.lib import filetools

        # As it was given (30d), for the message at the end.
        original_older_than = older_than
        msg = _("Unknown time delta: {older_than}")
        msg = msg.format(older_than=older_than)
        if older_than.endswith("m"):
            try:
                older_than = int(older_than[:-1])
            except ValueError as err:
                raise OTPmeException(msg) from err
            delta = timedelta(minutes=older_than)
        elif older_than.endswith("h"):
            try:
                older_than = int(older_than[:-1])
            except ValueError as err:
                raise OTPmeException(msg) from err
            delta = timedelta(hours=older_than)
        elif older_than.endswith("d"):
            try:
                older_than = int(older_than[:-1])
            except ValueError as err:
                raise OTPmeException(msg) from err
            delta = timedelta(days=older_than)
        elif older_than.endswith("w"):
            try:
                older_than = int(older_than[:-1])
            except ValueError as err:
                raise OTPmeException(msg) from err
            delta = timedelta(weeks=older_than)
        elif older_than.endswith("M"):
            try:
                older_than = int(older_than[:-1])
            except ValueError as err:
                raise OTPmeException(msg) from err
            older_than = older_than * 30
            delta = timedelta(days=older_than)
        elif older_than.endswith("Y"):
            try:
                older_than = int(older_than[:-1])
            except ValueError as err:
                raise OTPmeException(msg) from err
            older_than = older_than * 365
            delta = timedelta(days=older_than)
        else:
            raise OTPmeException(msg)

        now = datetime.now()
        backup_dirs = filetools.list_dir(backup_dir, sort_by="ctime")
        # Without a line when nothing was old enough, a dry run said
        # nothing at all, and that read like it had not looked.
        found = False
        for x_dir in backup_dirs:
            x_path = os.path.join(backup_dir, x_dir)
            if not os.path.isdir(x_path):
                continue
            try:
                date_obj = datetime.strptime(x_dir, "%Y-%m-%d_%H:%M:%S")
            except ValueError:
                continue
            diff = now - date_obj
            if diff < delta:
                continue
            found = True
            if dry_run:
                msg = _("Would remove: {x_path}")
                msg = msg.format(x_path=x_path)
                message(msg)
                continue
            shutil.rmtree(x_path)
            msg = _("Removed: {x_path}")
            msg = msg.format(x_path=x_path)
            message(msg)
        if not found:
            msg = _("No backup in {backup_dir} is older than {older_than}.")
            msg = msg.format(backup_dir=backup_dir, older_than=original_older_than)
            message(msg)

    def get_backupd_conn(self, host, server_fp=None, check_fp=True,
        backup_object=None):
        """ Connection to the backupd of <host>.

        Its certificate has to be the one <server_fp> names (see
        backup_host_fp in otpme(7) and BACKUP_HOST_FP in
        otpme.conf(5)): without one nothing is sent, and a wrong one
        fails. check_fp=False is for get_server_fp, which is how one
        learns it. No host authentication, see below.
        """
        from otpme.lib import filetools
        from otpme.lib.classes.backup import verify_server_fp
        from otpme.lib.classes.backup import normalize_server_fp
        if check_fp:
            if not server_fp:
                msg = _("No backup host fingerprint configured for object: {backup_object}: run 'otpme-backup get_server_fp {backup_object}'")
                msg = msg.format(backup_object=backup_object)
                raise OTPmeException(msg)
            normalize_server_fp(server_fp)
        cert = None
        key = None
        ca_data = None
        # The fingerprint is what tells us this is the backup server, not
        # a host authentication. That one only says the peer is some node
        # or host of the realm, and it goes both ways: the server has to
        # find us first. A backup host knows the nodes, but not the other
        # hosts (they are not synced to hosts), so for a host as client
        # it failed with "'NoneType' object has no attribute 'fqdn'". It
        # was asked for since 944937785, and backups of hosts stopped
        # working then. A machine outside of OTPme has no host key at all.
        require_host_auth = False
        # get_server_fp only reads the certificate the server shows in
        # the TLS handshake, and sends no command: no preauth either.
        auto_preauth = True
        if not check_fp:
            auto_preauth = False
        if config.backup_client_cert:
            if not config.backup_client_key:
                msg = _("Missing backup client cert.")
                raise OTPmeException(msg)
            if not config.backup_client_ca:
                msg = _("Missing backup client CA data.")
                raise OTPmeException(msg)
            try:
                cert = filetools.read_file(config.backup_client_cert)
            except Exception as e:
                msg = _("Failed to read backup client cert: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e
            try:
                key = filetools.read_file(config.backup_client_key)
            except Exception as e:
                msg = _("Failed to read backup client key: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e
            try:
                ca_data = filetools.read_file(config.backup_client_ca)
            except Exception as e:
                msg = _("Failed to read backup client CA data: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e
        try:
            backupd_conn = connections.get("backupd",
                                        node=host,
                                        timeout=3600,
                                        auto_auth=False,
                                        auto_preauth=auto_preauth,
                                        encrypt_session=False,
                                        verify_preauth=False,
                                        require_host_auth=require_host_auth,
                                        interactive=False,
                                        key=key,
                                        cert=cert,
                                        ca_data=ca_data)
        except Exception as e:
            msg = _("Failed to get backup connection: {host_name}: {e}")
            msg = msg.format(host_name=host, e=e)
            raise OTPmeException(msg) from e
        if check_fp:
            try:
                verify_server_fp(backupd_conn, server_fp, host)
            except Exception:
                backupd_conn.close()
                raise
        return backupd_conn

    def load_backup_object(self, backup_object):
        from otpme.lib.classes.backup import KEY_SIZE
        from otpme.lib.classes.backup import BACKUP_MODES
        if backup_object == "localhost":
            if not config.backup_repository:
                msg = _("No backup configured.")
                raise OTPmeException(msg)
            # server:type/site/name. Without the colon this used to be
            # an IndexError the except below did not catch.
            backup_server, sep, repository = config.backup_repository.partition(":")
            if not sep or not backup_server or not repository:
                msg = _("Invalid backup repository: {repository}")
                msg = msg.format(repository=config.backup_repository)
                raise OTPmeException(msg)
            source_dir = "/"
            backup_key = config.backup_key
            backup_mode = config.backup_mode
            if backup_mode not in BACKUP_MODES:
                msg = _("Invalid BACKUP_MODE: {mode}: must be pack or tree")
                msg = msg.format(mode=backup_mode)
                raise OTPmeException(msg)
            backup_excludes = config.backup_excludes
            backup_includes = config.backup_includes
            backup_repo_password = config.backup_repo_pass
            backup_exclude_special = config.backup_exclude_special
            backup_host_fp = config.backup_host_fp
            backup_enabled = True
        else:
            try:
                object_type = backup_object.split(":")[0]
                object_name = backup_object.split(":")[1]
            except IndexError as e:
                msg = _("Invalid backup object: {backup_object}")
                msg = msg.format(backup_object=backup_object)
                raise OTPmeException(msg) from e
            backup_key = None
            backup_mode = None
            backup_repo_password = None
            if object_type == "share":
                o = backend.get_object(object_type=object_type,
                                            name=object_name,
                                            realm=config.realm,
                                            site=config.site)
                if not o:
                    msg = _("Unknown share: {share_name}")
                    msg = msg.format(share_name=object_name)
                    raise OTPmeException(msg)
                if o.restore_share:
                    msg = _("Cannot backup restore share: {share_name}")
                    msg = msg.format(share_name=object_name)
                    raise OTPmeException(msg)
                backup_mode = "tree"
                source_dir = o.root_dir
                repository = f"{o.type}/{o.site}/{o.name}"
            elif object_type == "node":
                o = backend.get_object(object_type=object_type,
                                            name=object_name,
                                            realm=config.realm,
                                            site=config.site)
                if not o:
                    msg = _("Unknown node: {node_name}")
                    msg = msg.format(node_name=object_name)
                    raise OTPmeException(msg)
                if o.uuid != config.uuid:
                    msg = _("You have to run this command on node: {node_name}")
                    msg = msg.format(node_name=o.name)
                    raise OTPmeException(msg)
                backup_mode = "pack"
                source_dir = "/"
                repository = f"{o.type}/{o.site}/{o.name}"
            else:
                msg = _("Backup not supported for object type: {object_type}")
                msg = msg.format(object_type=object_type)
                raise OTPmeException(msg)
            mode = o.get_config_parameter("backup_mode")
            if mode:
                backup_mode = mode
            backup_enabled = o.get_config_parameter("backup_enabled")
            backup_server = o.get_config_parameter("backup_server")
            backup_key = o.get_config_parameter("backup_key")
            backup_repo_password = o.get_config_parameter("backup_repo_password")
            backup_excludes = o.get_config_parameter("backup_excludes")
            backup_includes = o.get_config_parameter("backup_includes")
            backup_exclude_special = o.get_config_parameter("backup_exclude_special")
            backup_host_fp = o.get_config_parameter("backup_host_fp")
        if not backup_server:
            msg = _("No backup server configured for object: {backup_object}")
            msg = msg.format(backup_object=backup_object)
            raise OTPmeException(msg)
        if not backup_repo_password:
            msg = _("No backup repository password configured for object: {backup_object}")
            msg = msg.format(backup_object=backup_object)
            raise OTPmeException(msg)
        if not backup_key:
            msg = _("No backup key configured for object: {backup_object}")
            msg = msg.format(backup_object=backup_object)
            raise OTPmeException(msg)
        aes_key = bytes.fromhex(backup_key)
        key_len = len(aes_key)
        if key_len != KEY_SIZE:
            msg = _("Invalid AES key len: required {KEY_SIZE}, got {key_len}")
            msg = msg.format(KEY_SIZE=KEY_SIZE, key_len=key_len)
            raise OTPmeException(msg)
        return (repository,
                source_dir,
                backup_server,
                backup_repo_password,
                aes_key,
                backup_excludes,
                backup_includes,
                backup_exclude_special,
                backup_enabled,
                backup_mode,
                backup_host_fp)

    def handle_backup_command(self, command, subcommand, command_line):
        """ Handle backup command. """
        if config.system_user() != "root":
            msg = ("You must be root for this command.")
            raise OTPmeException(msg)
        # Register modules.
        register_module('otpme.lib.classes.share')
        register_module('otpme.lib.classes.node')
        # Init cache.
        cache.init()
        cache.enable()
        self.init(use_backend=True)

        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(command_syntax=command_syntax,
                                        command_line=command_line,
                                        command_args=self.command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))

        if subcommand == "start":
            try:
                backup_object = command_args['backup_object']
            except KeyError:
                return self.get_help()
            try:
                exclude = command_args['exclude']
            except KeyError:
                exclude = []
            try:
                include = command_args['include']
            except KeyError:
                include = []
            try:
                skip_special = command_args['skip_special']
            except KeyError:
                skip_special = None
            try:
                apply_retention = command_args['apply_retention']
            except KeyError:
                apply_retention = False
            try:
                dry_run = command_args['dry_run']
            except KeyError:
                dry_run = False
            return self.start_backup(backup_object,
                                    exclude=exclude,
                                    include=include,
                                    skip_special=skip_special,
                                    apply_retention=apply_retention,
                                    dry_run=dry_run)
        if subcommand == "status":
            return self.list_running_backups()

        if subcommand == "get_server_fp":
            try:
                backup_object = command_args['backup_object']
            except KeyError:
                return self.get_help()
            return self.get_backup_server_fp(backup_object)

        if subcommand == "list":
            try:
                backup_object = command_args['backup_object']
            except KeyError:
                return self.get_help()
            return self.list_backup_snapshots(backup_object)

        if subcommand == "ls":
            try:
                backup_object = command_args['backup_object']
            except KeyError:
                return self.get_help()
            try:
                snap_name = command_args['snap_name']
            except KeyError:
                return self.get_help()
            try:
                path = command_args['path']
            except KeyError:
                path = None
            try:
                full_path = command_args['full_path']
            except KeyError:
                full_path = False
            try:
                recursive = command_args['recursive']
            except KeyError:
                recursive = False
            return self.list_backup_snapshot(backup_object,
                                            snap_name,
                                            path,
                                            full_path=full_path,
                                            recursive=recursive)

        if subcommand == "restore":
            try:
                backup_object = command_args['backup_object']
            except KeyError:
                return self.get_help()
            try:
                snap_name = command_args['snap_name']
            except KeyError:
                snap_name = None
            try:
                destination_dir = command_args['destination_dir']
            except KeyError:
                return self.get_help()
            try:
                path = command_args['path']
            except KeyError:
                path = None
            try:
                dry_run = command_args['dry_run']
            except KeyError:
                dry_run = False
            return self.restore_from_snapshot(backup_object,
                                            destination_dir,
                                            snap_name,
                                            path,
                                            dry_run=dry_run)

    def start_backup(self, backup_object, exclude=None, include=None,
        return_result=False, skip_special=None, apply_retention=True,
        dry_run=False):
        from otpme.lib import pidfile
        from otpme.lib.classes.backup import BackupClient
        if exclude is None:
            exclude = []
        if include is None:
            include = []
        special_files = True
        if skip_special:
            special_files = False
        repository, \
        source_dir, \
        backup_server, \
        repo_pass, \
        aes_key, \
        backup_excludes, \
        backup_includes, \
        backup_exclude_special, \
        backup_enabled, \
        backup_mode, \
        backup_host_fp = self.load_backup_object(backup_object)
        if not backup_enabled:
            if not config.force:
                msg = _("Backups disabled for object: {backup_object}")
                msg = msg.format(backup_object=backup_object)
                raise OTPmeException(msg)
        if not os.path.exists(source_dir):
            msg = _("Source directory does not exist: {source_dir}")
            msg = msg.format(source_dir=source_dir)
            raise OTPmeException(msg)
        if not exclude:
            exclude = backup_excludes
        if not include:
            include = backup_includes
        if skip_special is None:
            if backup_exclude_special:
                special_files = False
        backupd_conn = self.get_backupd_conn(backup_server,
                                            server_fp=backup_host_fp,
                                            backup_object=backup_object)
        backupd_conn.open_repository(repository=repository,
                                    password=repo_pass,
                                    write=True)
        if not dry_run:
            # The repository (<type>/<site>/<name>) quoted, so that
            # list_running_backups() gets it back as it was: a name may
            # have a "_" in it, and "/" written as "_" made share
            # my_data into share/<site>/my/data.
            pidfile_name = urllib.parse.quote(repository, safe="")
            pidfile_name = f"backup-{pidfile_name}.pid"
            pid_file = os.path.join(config.pidfile_dir, pidfile_name)
            log_msg = _("Starting backup: {backup_object}", log=True)[1]
            log_msg = log_msg.format(backup_object=backup_object)
            self.logger.info(log_msg)
            # Takes the pidfile and raises AlreadyRunning where another
            # backup of this repository holds it.
            try:
                pidfile.create_pidfile(pid_file, proc_name="Backup")
            except AlreadyRunning:
                msg = _("Already running.")
                raise OTPmeException(msg) from None
            backupd_conn.start_backup(mode=backup_mode)
        client = BackupClient(server=backupd_conn, key=aes_key, compress=True)
        try:
            result = client.backup(source=source_dir,
                                    special_files=special_files,
                                    excludes=exclude,
                                    includes=include,
                                    dry_run=dry_run)
        finally:
            if not dry_run:
                pidfile.remove_pidfile(pid_file)
        if not apply_retention:
            if not return_result:
                self._raise_not_backed_up(result)
                return self._backup_summary(result)
            return result
        log_lines = []
        log_msg = _("Applying retention: {backup_object}", log=True)[1]
        log_msg = log_msg.format(backup_object=backup_object)
        log_lines.append(log_msg)
        # The backup server runs the retention as a job of its own and
        # answers right away; what it deletes is in its log, see
        # otpme.lib.classes.backup_job. A server of before that answered
        # when it was done, with the list of deleted snapshots.
        retention_result = backupd_conn.apply_retention()
        if isinstance(retention_result, list):
            if retention_result:
                log_msg = _("Retention deleted snapshots: {deleted_snapshots}", log=True)[1]
                log_msg = log_msg.format(deleted_snapshots=retention_result)
            else:
                log_msg = _("Retention deleted no snapshots.", log=True)[1]
        else:
            log_msg = str(retention_result)
        log_lines.append(log_msg)
        log_msg = _("Backup finished: {backup_object}", log=True)[1]
        log_msg = log_msg.format(backup_object=backup_object)
        log_lines.append(log_msg)

        for line in log_lines:
            self.logger.info(line)

        if not return_result:
            self._raise_not_backed_up(result)
            return self._backup_summary(result)

        backup_log = result['log']
        backup_log += log_lines
        result['log'] = backup_log
        return result

    @staticmethod
    def _backup_summary(result):
        """ What a backup run by hand says at the end: files, size, time
        and how fast, as a restore does. Nothing for a dry run, which
        lists the entries. """
        if not isinstance(result, dict):
            return None
        return result.get('summary')

    def _raise_not_backed_up(self, result):
        """ A backup run by hand ends with an error if entries of the
        source could not be read. Its snapshot is there all the same. """
        if not isinstance(result, dict):
            # A dry run.
            return
        if not result.get('not_backed_up'):
            return
        # The first one: files that changed while they were read are a
        # warning after it, and no error.
        raise OTPmeException(result['warnings'][0])

    def list_running_backups(self):
        import re
        from otpme.lib import pidfile
        for x in os.listdir(config.pidfile_dir):
            pid_file = os.path.join(config.pidfile_dir, x)
            if not os.path.basename(pid_file).startswith("backup-"):
                continue
            if not pidfile.is_running(pid_file):
                continue
            backup_start = os.path.getmtime(pid_file)
            backup_start = datetime.datetime.fromtimestamp(backup_start)
            backup_start = backup_start.strftime('%H:%M:%S %d.%m.%Y')
            backup_object = re.sub('^backup-(.*).pid$', r'\1', x)
            backup_object = urllib.parse.unquote(backup_object)
            print(backup_object, f"(running since {backup_start})")

    def get_backup_server_fp(self, backup_object):
        """ The fingerprint of the certificate of the backup server of
        <backup_object>, to be set as BACKUP_HOST_FP or backup_host_fp.

        Only the TLS handshake runs, without a host authentication (see
        get_backupd_conn()). TLS checks that the site CA signed the
        cert; whether it is the cert of the right host is what the
        admin checks by comparing the fingerprint, before setting it.
        """
        from otpme.lib.classes.backup import get_server_fp
        load_result = self.load_backup_object(backup_object)
        backup_server = load_result[2]
        backupd_conn = self.get_backupd_conn(backup_server, check_fp=False)
        try:
            server_fp = get_server_fp(backupd_conn)
        finally:
            backupd_conn.close()
        return server_fp

    def list_backup_snapshots(self, backup_object):
        from otpme.lib.classes.backup import _format_size
        repository, \
        source_dir, \
        backup_server, \
        repo_pass, \
        aes_key, \
        backup_excludes, \
        backup_includes, \
        backup_exclude_special, \
        backup_enabled, \
        backup_mode, \
        backup_host_fp = self.load_backup_object(backup_object)
        backupd_conn = self.get_backupd_conn(backup_server,
                                            server_fp=backup_host_fp,
                                            backup_object=backup_object)
        backupd_conn.open_repository(repository=repository, password=repo_pass)
        snaps = backupd_conn.list_snapshots()
        if not snaps:
            print("No backups found.")
        else:
            print(f"{'NAME':<30}  {'FILES':>7}  {'INODES':>7}  {'DATA':>10}  {'STORED':>10}  {'START':<20}  {'END':<20}  {'DURATION':<14}  STATUS")
            print("-" * 160)
            for s in snaps:
                if s["running"]:
                    since = s["running_since"] or "?"
                    status = f"RUNNING since {since}"
                elif s["complete"]:
                    status = "ok"
                    if s.get("not_backed_up"):
                        status = f"ok ({s['not_backed_up']} not backed up)"
                else:
                    status = "INCOMPLETE"
                start = s.get("start_time", "") or ""
                end = s.get("end_time", "") or ""
                dur = s.get("duration", "") or ""
                data = _format_size(s.get("total_bytes", 0))
                stored = _format_size(s.get("stored_bytes", 0))
                print(f"{s['name']:<30}  {s['files']:>7}  {s['inodes']:>7}  {data:>10}  {stored:>10}  {start:<20}  {end:<20}  {dur:<14}  {status}")
            total_files = sum(s['files'] for s in snaps)
            total_inodes = sum(s['inodes'] for s in snaps)
            sum_data = sum(s.get('total_bytes', 0) for s in snaps)
            sum_stored = sum(s.get('stored_bytes', 0) for s in snaps)
            print("-" * 160)
            print(f"{'TOTAL':<30}  {total_files:>7}  {total_inodes:>7}  {_format_size(sum_data):>10}  {_format_size(sum_stored):>10}")
            print(f"\n{len(snaps)} snapshot(s)")

    def list_backup_snapshot(self, backup_object, snap_name, path=None, full_path=False, recursive=False):
        from otpme.lib.classes.backup import BackupClient
        repository, \
        source_dir, \
        backup_server, \
        repo_pass, \
        aes_key, \
        backup_excludes, \
        backup_includes, \
        backup_exclude_special, \
        backup_enabled, \
        backup_mode, \
        backup_host_fp = self.load_backup_object(backup_object)
        backupd_conn = self.get_backupd_conn(backup_server,
                                            server_fp=backup_host_fp,
                                            backup_object=backup_object)
        backupd_conn.open_repository(repository=repository, password=repo_pass)
        client = BackupClient(server=backupd_conn, key=aes_key)
        client.print_contents(snap_name, path, full_path=full_path, recursive=recursive)

    def restore_from_snapshot(self, backup_object, destination_dir,
        snap_name=None, path=None, dry_run=False):
        from otpme.lib.classes.backup import BackupClient
        repository, \
        source_dir, \
        backup_server, \
        repo_pass, \
        aes_key, \
        backup_excludes, \
        backup_includes, \
        backup_exclude_special, \
        backup_enabled, \
        backup_mode, \
        backup_host_fp = self.load_backup_object(backup_object)
        backupd_conn = self.get_backupd_conn(backup_server,
                                            server_fp=backup_host_fp,
                                            backup_object=backup_object)
        backupd_conn.open_repository(repository=repository, password=repo_pass)
        backupd_conn.start_restore()
        if snap_name is None:
            snaps = backupd_conn.list_snapshots()
            if not snaps:
                msg = _("No snapshots in repository: {backup_object}")
                msg = msg.format(backup_object=backup_object)
                raise OTPmeException(msg)
            snap_name = snaps[-1]['name']
        client = BackupClient(server=backupd_conn, key=aes_key)
        # What was restored and how fast, printed by the caller.
        return client.restore(snap_name, destination_dir, path,
                            dry_run=dry_run)

    def handle_tool_command(self, command, subcommand, command_line):
        """ Handle tool command. """
        # FIXME: use cli.get_opts() for all -tool commands!
        if subcommand == "join" or subcommand == "leave":
            if config.system_user() != "root":
                msg = ("You must be root for this command.")
                raise OTPmeException(msg)
            # Register modules.
            register_module('otpme.lib.classes.realm')
            register_module('otpme.lib.classes.site')
            register_module('otpme.lib.classes.unit')
            register_module('otpme.lib.classes.ca')
            register_module('otpme.lib.classes.host')
            register_module('otpme.lib.classes.node')
            register_module('otpme.lib.classes.client')
            register_module('otpme.lib.classes.user')
            register_module('otpme.lib.classes.group')
            register_module('otpme.lib.classes.policy')
            register_module('otpme.lib.classes.dictionary')
            register_module('otpme.lib.filetools')
            register_module('otpme.lib.policy')
            # Init cache.
            cache.init()
            cache.enable()

            # Get command syntax.
            try:
                command_syntax = self.get_command_syntax(command, subcommand)
            except Exception:
                msg = _("Unknown command: {subcommand}")
                msg = msg.format(subcommand=subcommand)
                return self.get_help(msg)

            # Parse command line.
            try:
                object_cmd, \
                object_required, \
                object_identifier, \
                command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=command_line,
                                            command_args=self.command_args)
            except Exception as e:
                if str(e) == "help":
                    return self.get_help()
                elif str(e) != "":
                    return self.get_help(str(e))
            # Set realm join mode.
            config.realm_join = True
            # Disable object locks while doing realm join/leave.
            config.locking_enabled = False

            if subcommand == "join":
                return self.handle_join_command(object_identifier, command_args)

            if subcommand == "leave":
                return self.handle_leave_command(object_identifier, command_args)

        if subcommand == "login":
            return self.handle_login_command(command, subcommand, command_line)

        if subcommand == "logout":
            return self.logout()

        if subcommand == "whoami":
            return self.whoami()

        if subcommand == "who":
            return self.who()

        if subcommand == "host_who":
            return self.host_who()

        if subcommand == "message":
            return self.handle_message_command(command, command_line)

        if subcommand == "get_login_token":
            login_token = self.get_login_token()
            if not login_token:
                raise OTPmeException(_("Not logged in."))
            return login_token

        if subcommand == "get_login_token_type":
            login_token = self.get_login_token_type()
            if not login_token:
                raise OTPmeException(_("Not logged in."))
            return login_token

        if subcommand == "get_login_pass_type":
            login_pass_type = self.get_login_pass_type()
            if not login_pass_type:
                raise OTPmeException(_("Not logged in."))
            return login_pass_type

        if subcommand == "do_sync":
            # Init cache.
            cache.init()
            cache.enable()
            return self.handle_do_sync_command(command, subcommand, command_line)

        if subcommand == "force_sync":
            return self.handle_force_sync_command(command_line)

        if subcommand == "add_signer" \
        or subcommand == "del_signer" \
        or subcommand == "show_signer" \
        or subcommand == "enable_signer" \
        or subcommand == "disable_signer" \
        or subcommand == "update_signer":
            return self.handle_sign_command(command, subcommand, command_line)

        if subcommand == "update_host_keys":
            return self.handle_update_host_keys_command(command, command_line)

        if subcommand == "update_user_keys":
            return self.handle_update_user_keys_command(command, command_line)

        if subcommand == "dump" or subcommand == "sync" or subcommand == "resync":
            if config.use_api:
                raise OTPmeException(_("Command invalid for API mode."))

            if subcommand == "dump":
                return self.handle_dump_command(command_line)

            if subcommand == "sync" or subcommand == "resync":
                return self.handle_sync_command(command_line, command, subcommand)

        if subcommand == "sync_status":
            try:
                sync_type = sys.argv[1]
            except Exception:
                sync_type = None
            return self.handle_sync_status_command(sync_type)

        if subcommand == "gen_motp":
            return self.handle_gen_motp_command(command_line)

        if subcommand == "gen_mschap":
            return self.handle_gen_mschap_command(command_line)

        if subcommand == "gen_refresh":
            return self.handle_gen_refresh_command(command_line)

        if subcommand == "gen_refresh_mschap":
            return self.handle_refresh_mschap_command(command_line)

        if subcommand == "gen_logout":
            return self.handle_gen_logout_command(command_line)

        if subcommand == "gen_logout_mschap":
            return self.handle_logout_mschap_command(command_line)

        if subcommand == "dump_object":
            return self.handle_dump_object_command(command_line)

        if subcommand == "delete_object":
            return self.handle_delete_object_command(command_line)

        if subcommand == "check_duplicate_ids":
            return self.handle_duplicate_ids_command(command, subcommand)

        if subcommand == "dump_index":
            return self.handle_dump_index_command(command_line)

        if subcommand == "login_benchmark":
            return self.handle_login_benchmark(command, subcommand)

        if subcommand == "mass_object_add":
            return self.handle_mass_object_add(command, subcommand)

        if subcommand == "import":
            return self.handle_import_command(command, subcommand)

        if subcommand == "get_realm":
            return self.handle_get_realm_command()

        if subcommand == "get_site":
            return self.handle_get_site_command()

        if subcommand == "get_user_site":
            return self.handle_get_user_site_command()

        # The services under OTPme are root's. index asked, cache and
        # radius did not, and a user got a Python error of kill() or of
        # a socket directory instead of being told.
        if subcommand in ("index", "cache", "radius"):
            if config.system_user() != "root":
                msg = _("You need to be root to run {command} commands.")
                msg = msg.format(command=subcommand)
                raise OTPmeException(msg)

        if subcommand == "cache":
            return self.handle_cache_command(command_line)

        if subcommand == "index":
            try:
                command = command_line[0]
            except Exception:
                return self.get_help()
            if command == "backup":
                return self.handle_index_backup()
            elif command == "restore":
                try:
                    restore_file = command_line[1]
                except Exception:
                    restore_file = None
                if not restore_file:
                    return self.get_help()
                # An error, not a line on the screen and exit 0.
                if stuff.controld_status():
                    msg = _("Please stop OTPme daemon first.")
                    raise OTPmeException(msg)
                return self.handle_index_restore(restore_file)
            else:
                return self.handle_index_command(command_line)

        if subcommand == "regen_master_key":
            return self.regen_master_key()

        if subcommand == "renew_auth_key":
            return self.renew_auth_key()

        if subcommand == "renew_cert":
            return self.renew_host_cert()

        if subcommand == "show_sessions":
            return self.handle_show_sessions_command(command_line)

        if subcommand == "get_login_session_id":
            return self.get_login_session_id()

        if subcommand == "get_jwt":
            return self.handle_get_jwt_command(command_line)

        if subcommand == "get_sotp":
            return self.get_sotp(command, subcommand)

        if subcommand == "get_srp":
            return self.get_srp()

        if subcommand == "get_private_key" \
        or subcommand == "add_private_key" \
        or subcommand == "del_private_key":
            return self.handle_private_key_command(command, subcommand)

        if subcommand == "get_tty":
            return self.get_tty()

        if subcommand == "get_display":
            return self.get_display()

        if subcommand == "reneg":
            return self.handle_reneg_command()

        if subcommand == "start_ssh_agent":
            return self.start_ssh_agent()

        if subcommand == "stop_ssh_agent":
            self.stop_ssh_agent()
            return ""

        if subcommand == "restart_ssh_agent":
            return self.restart_ssh_agent()

        if subcommand == "radius":
            return self.handle_radius_command(command_line)

        if subcommand == "ssh_agent_status":
            return self.ssh_agent_status()

        if subcommand == "search":
            return self.handle_search_command(command_line)

        if subcommand == "backup":
            # It reads the tree of this node.
            if config.system_user() != "root":
                msg = _("You need to be root to run {command} commands.")
                msg = msg.format(command=subcommand)
                raise OTPmeException(msg)
            from otpme.lib.register import register_modules
            register_modules()
            # Get command syntax.
            try:
                command_syntax = self.get_command_syntax(command, subcommand)
            except Exception:
                msg = _("Unknown command: {subcommand}")
                msg = msg.format(subcommand=subcommand)
                return self.get_help(msg)

            # Parse command line.
            try:
                object_cmd, \
                object_required, \
                object_identifier, \
                command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=command_line,
                                            command_args=self.command_args)
            except Exception as e:
                if str(e) == "help":
                    return self.get_help()
                elif str(e) != "":
                    return self.get_help(str(e))
            try:
                backup_dir = command_args['backup_dir']
            except KeyError:
                return self.get_help()
            try:
                remove_older_than = command_args['remove_older_than']
            except KeyError:
                remove_older_than = None
            if remove_older_than:
                try:
                    dry_run = command_args['dry_run']
                except KeyError:
                    dry_run = False
                return self.remove_old_backups(backup_dir, remove_older_than, dry_run)
            return self.do_backup(backup_dir)

        if subcommand == "unpin_offline_token":
            register_module("otpme.lib.offline_token")
            return self.unpin_offline_token()

        if subcommand == "pin_offline_token":
            register_module("otpme.lib.offline_token")
            return self.pin_offline_token()

        if subcommand == "show_offline_token":
            register_module("otpme.lib.offline_token")
            try:
                command_syntax = self.get_command_syntax(command, subcommand)
            except Exception:
                msg = _("Unknown command: {subcommand}")
                msg = msg.format(subcommand=subcommand)
                return self.get_help(msg)

            # Parse command line.
            try:
                object_cmd, \
                object_required, \
                object_identifier, \
                command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=command_line,
                                            command_args=self.command_args)
            except Exception as e:
                if str(e) == "help":
                    return self.get_help()
                elif str(e) != "":
                    return self.get_help(str(e))
            show_secret = bool(command_args.get('show_secret'))
            return self.show_offline_token(token_id=object_identifier,
                                        show_secret=show_secret)

        if subcommand == "restore":
            from otpme.lib.register import register_modules
            register_modules()
            # Get command syntax.
            try:
                command_syntax = self.get_command_syntax(command, subcommand)
            except Exception:
                msg = _("Unknown command: {subcommand}")
                msg = msg.format(subcommand=subcommand)
                return self.get_help(msg)

            # Parse command line.
            try:
                object_cmd, \
                object_required, \
                object_identifier, \
                command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=command_line,
                                            command_args=self.command_args)
            except Exception as e:
                if str(e) == "help":
                    return self.get_help()
                elif str(e) != "":
                    return self.get_help(str(e))
            try:
                restore_dir = command_args['restore_dir']
            except KeyError:
                restore_dir = None
            try:
                restore_file = command_args['restore_file']
            except KeyError:
                restore_file = None
            if not restore_dir and not restore_file:
                return self.get_help()
            if restore_dir and restore_file:
                msg = _("Please give -d or -f, not both.")
                raise OTPmeException(msg)
            if restore_dir:
                # It writes the tree of this node.
                if config.system_user() != "root":
                    msg = _("You need to be root to run {command} commands.")
                    msg = msg.format(command=subcommand)
                    raise OTPmeException(msg)
                if stuff.controld_status():
                    msg = _("Please stop OTPme daemon first.")
                    raise OTPmeException(msg)
                return self.full_restore(restore_dir)
            if restore_file:
                return self.restore_object(restore_file)

        if subcommand == "sign" \
        or subcommand == "verify" \
        or subcommand == "encrypt" \
        or subcommand == "decrypt":
            return self.handle_key_script_command(subcommand)

        if subcommand == "reset_reauth":
            return self.send_command(daemon="mgmtd",
                                    command="reset_reauth",
                                    parse_command_syntax=False)
        if subcommand == "do_reauth":
            return self.send_command(daemon="mgmtd",
                                    command="do_reauth",
                                    parse_command_syntax=False)
        if subcommand == "test":
            from otpme.lib import test
            test.test()
            return ""

        return self.get_help()

    def handle_trash_command(self, command, subcommand, command_line):
        """ Handle tool command. """
        if config.use_api:
            #register_module('otpme.lib.host')
            #register_module('otpme.lib.cache')
            register_module('otpme.lib.trash')
            register_module('otpme.lib.multiprocessing')
            # Enable cache.
            cache.init()
            cache.enable()
            self.init(use_backend=True)

        command_args = {}
        # Send command.
        response = self.send_command(daemon="mgmtd",
                                command=command,
                                command_args=command_args)
        return response

    def handle_deploy_command(self, command, subcommand, command_line,
        client_type="CLIENT"):
        """ Handle deploy command: the configuration management of
        hosts. The job is signed with the sign key of the user asking
        for it, which is why this goes through the same callback as
        signing an object. """
        if config.use_api:
            register_module('otpme.lib.deploy')
            register_module('otpme.lib.multiprocessing')
            cache.init()
            cache.enable()
            self.init(use_backend=True)

        login_user = config.login_user
        if subcommand == "results" and "--watch" in command_line:
            return self.watch_deploy_results(command, subcommand,
                                            command_line,
                                            client_type=client_type)
        # Send command.
        command_args = {}
        response = self.send_command(daemon="mgmtd",
                                command=command,
                                command_args=command_args,
                                username=login_user,
                                client_type=client_type)
        return response

    def watch_deploy_results(self, command, subcommand, command_line,
        client_type="CLIENT"):
        """ otpme-deploy results --watch: the results of a job as the
        hosts send them, until none is left to come.

        Asked again every DEPLOY_WATCH_INTERVAL seconds, with the results
        already shown, so each answer holds only what is new (see
        deploy.show_results()). Ctrl-C ends it; the job goes on.

        Ctrl-C is put back before each wait. Every request opens a
        connection to mgmtd, and that puts in a SIGINT handler of its
        own which neither raises nor passes the signal on, and leaves it
        there (see rac_client.interruptible()). So the KeyboardInterrupt
        below never came, and nothing stopped the watching. """
        import signal
        from otpme.lib import json
        def stop_watching(_signal, _frame):
            raise KeyboardInterrupt
        org_int_handler = signal.getsignal(signal.SIGINT)
        login_user = config.login_user
        seen = []
        printed = False
        try:
            while True:
                command_args = {'watch': True, 'seen': seen}
                response = self.send_command(daemon="mgmtd",
                                        command=command,
                                        subcommand=subcommand,
                                        command_line=list(command_line),
                                        command_args=command_args,
                                        username=login_user,
                                        client_type=client_type)
                answer = json.decode(response)
                if answer['output']:
                    if printed:
                        # One empty line between what two runs said, as
                        # without --watch.
                        print("", flush=True)
                    print(answer['output'], flush=True)
                    printed = True
                seen = answer['seen']
                if answer['done']:
                    return answer['summary']
                signal.signal(signal.SIGINT, stop_watching)
                time.sleep(DEPLOY_WATCH_INTERVAL)
        except KeyboardInterrupt:
            return ""
        finally:
            signal.signal(signal.SIGINT, org_int_handler)

    def handle_inventory_command(self, command, subcommand, command_line):
        """ Handle inventory command: the system and the packages of
        hosts, as their confd reports them. """
        if config.use_api:
            register_module('otpme.lib.inventory')
            cache.init()
            cache.enable()
            self.init(use_backend=True)

        login_user = config.login_user
        # Send command.
        command_args = {}
        response = self.send_command(daemon="mgmtd",
                                command=command,
                                command_args=command_args,
                                username=login_user)
        return response

    def handle_get_realm_command(self):
        """ Handle get realm command. """
        #init_otpme()
        self.init()
        return config.realm

    def handle_get_site_command(self):
        """ Handle get site command. """
        #init_otpme()
        self.init()
        return config.site

    def handle_get_user_site_command(self):
        """ Handle get user site command. """
        try:
            hostd_conn = connections.get("hostd")
        except Exception as e:
            log_msg = _("Failed to get hostd connection: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            return
        user_site = hostd_conn.get_user_site(config.login_user)
        return user_site

    def handle_cache_command(self, command_line):
        """ Handle cache command. """
        from otpme.lib.register import register_modules
        if len(command_line) < 1:
            return self.get_help()
        # Register modules.
        register_modules()
        # Reload config after module registration.
        config.reload()
        command = command_line[0]
        _cache = config.get_cache_module()
        result = _cache.command(command)
        # start and restart say whether it came up. That was dropped, and
        # a cache that did not start ended the command without a word.
        if command in ("start", "restart") and result is False:
            msg = _("The cache did not start.")
            raise OTPmeException(msg)

    def handle_index_command(self, command_line):
        """ Handle index command. """
        from otpme.lib.register import register_modules
        if len(command_line) < 1:
            return self.get_help()
        # Register modules.
        register_modules()
        # Reload config after module registration.
        config.reload()
        _index = config.get_index_module()
        command = command_line[0]
        if command == "fix":
            self.init()
            backend.init()
            return backend.index_fix()
        if command == "rebuild":
            try:
                config_dir = command_line[1]
            except IndexError:
                config_dir = None
            if config_dir:
                if not os.path.isdir(config_dir):
                    msg = _("Path must be a directory.")
                    raise OTPmeException(msg)
                self.init()
                backend.init()
                return backend.index_rebuild_object(config_dir)
        result = _index.command(command)
        # The same as for the cache, see handle_cache_command().
        if command in ("start", "restart") and result is False:
            msg = _("The index did not start.")
            raise OTPmeException(msg)

    def handle_index_backup(self):
        """ Handle index backup command. """
        from otpme.lib.index import do_index_backup
        from otpme.lib.register import register_modules
        # Register modules.
        register_modules()
        # Reload config after module registration.
        config.reload()
        _index = config.get_index_module()
        self.init()
        backend.init()
        if not _index.status():
            _index.start()
        index_data = do_index_backup()
        index_data = json.dumps(index_data)
        return index_data

    def handle_index_restore(self, restore_file):
        """ Handle index restore command. """
        from otpme.lib import filetools
        from otpme.lib.index import do_index_restore
        from otpme.lib.register import register_modules
        # Register modules.
        register_modules()
        # Reload config after module registration.
        config.reload()
        _index = config.get_index_module()
        backend.init()
        if not _index.status():
            _index.start()
        if not os.path.exists(restore_file):
            msg = _("No such file or directory: {restore_file}")
            msg = msg.format(restore_file=restore_file)
            raise OTPmeException(msg)
        # Into an empty index only. The index has no unique keys: into
        # one that is filled every entry went in a second time, and only
        # creating the DB indices afterwards failed -- with the doubles
        # already committed.
        try:
            found = backend.search(attribute="uuid",
                                    value="*",
                                    return_type="uuid",
                                    size_limit=1)
        except SizeLimitExceeded:
            found = True
        if found:
            msg = _("The index is not empty. Restore into an empty one (index drop, index init).")
            raise OTPmeException(msg)
        try:
            file_content = filetools.read_file(restore_file)
        except Exception as e:
            msg = _("Error reading index dump file: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        index_data = json.loads(file_content)
        try:
            do_index_restore(index_data)
        except Exception as e:
            msg = _("Failed to do index restore: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        msg = _("Creating DB indexes...")
        print(msg)
        _index.command("create_db_indices")
        return

    def handle_radius_command(self, command_line):
        """ Handle radius command. """
        from otpme.lib.freeradius.utils import stop
        from otpme.lib.freeradius.utils import start
        from otpme.lib.freeradius.utils import status
        from otpme.lib.register import register_modules
        if len(command_line) < 1:
            return self.get_help()
        try:
            command = command_line[0]
        except Exception:
            return self.get_help()
        # freeradius/utils.py says what went wrong with a plain
        # Exception ("Freeradius already running.", not running at all),
        # and that ended in a traceback. Said as an error now.
        if command in ("start", "stop", "restart", "status"):
            try:
                if command in ("start", "restart"):
                    # Register modules.
                    register_modules()
                    self.init(use_backend=True)
                if command in ("stop", "restart"):
                    stop()
                if command in ("start", "restart"):
                    start()
                if command == "status":
                    status()
                    return _("Freeradius running.")
            except OTPmeException:
                raise
            except Exception as e:
                raise OTPmeException(str(e)) from e
            return
        if command == "reload":
            # Through hostd, which has it done on every node. Without
            # hostd, or when it said no, this ended without a word.
            try:
                hostd_conn = connections.get("hostd")
            except Exception as e:
                msg = _("Failed to get hostd connection: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e
            status, \
            status_code, \
            reply, \
            binary_data = hostd_conn.send(command="reload_radius")
            if status is False:
                raise OTPmeException(reply)
            return reply

        if command == "test":
            import pyrad.packet
            from pyrad.client import Client
            from pyrad.dictionary import Dictionary
            from radius_eap_mschapv2 import RADIUS
            mschap = False
            if "--mschap" in command_line:
                mschap = True
                command_line.remove("--mschap")
            usage_help = _("Usage: otpme-tool radius test [--mschap] <username> <password> <nas_id> <secret>")
            if "-h" in command_line:
                print(usage_help)
                return

            radius_host = "127.0.0.1"
            radius_nas_ip = "127.0.0.1"
            try:
                username = command_line[1]
                password = command_line[2]
                radius_nas_id = command_line[3]
                radius_secret = command_line[4]
            except IndexError:
                print(usage_help)
                return
            # What the two libraries raise came out as it was: pyrad's
            # Timeout, a TimeoutError, or "ValueError: Stage 2 : the server
            # doesn't respond as expected" for a password that was refused.
            # No answer at all is most often a wrong secret: FreeRADIUS
            # drops a request it cannot verify without a word.
            no_answer_msg = _("No answer from the RADIUS server on {host}. Is FreeRADIUS running, and is the secret the one of the client with this address?")
            no_answer_msg = no_answer_msg.format(host=radius_host)
            if mschap:
                msg = _("Sending MSCHAP radius request.")
                print(msg)
                r = RADIUS(radius_host, radius_secret, radius_nas_ip, radius_nas_id, eap=True)
                try:
                    status = r.is_credential_valid(username, password)
                except TimeoutError as e:
                    raise OTPmeException(no_answer_msg) from e
                except ValueError:
                    # The EAP exchange did not end in a success: the
                    # server said no somewhere on the way.
                    status = False
                except OSError as e:
                    msg = _("Radius request failed: {error}")
                    raise OTPmeException(msg.format(error=e)) from e
            else:
                from pyrad.client import Timeout as RadiusTimeout
                msg = _("Sending radius request.")
                print(msg)
                radius_dict = os.path.join(config.config_dir, "radius", "dictionary")
                radius_secret = radius_secret.encode()
                srv = Client(server=radius_host,
                			secret=radius_secret,
                            dict=Dictionary(radius_dict))
                # Create request.
                req = srv.CreateAuthPacket(code=pyrad.packet.AccessRequest,
                						   User_Name=username,
                						   NAS_Identifier=radius_nas_id)
                req["User-Password"] = req.PwCrypt(password)
                # Send request.
                try:
                    response = srv.SendPacket(req)
                except RadiusTimeout as e:
                    raise OTPmeException(no_answer_msg) from e
                except OSError as e:
                    msg = _("Radius request failed: {error}")
                    raise OTPmeException(msg.format(error=e)) from e
                status = False
                if response.code == pyrad.packet.AccessAccept:
                    status = True
            if not status:
                msg = _("Radius request failed.")
                raise OTPmeException(msg)
            msg = _("Radius request successful.")
            print(msg)
            return
        msg = _("Unknown command: {command}")
        msg = msg.format(command=command)
        raise OTPmeException(msg)

    def handle_show_sessions_command(self, command_line):
        """ Handle show sessions command.

        Read by hand and not through get_opts(): the PID of a login is
        all it takes. Anything more, or anything that is no PID, gets
        the help instead of a search for a session of that name.
        """
        login_pid = None
        if len(command_line) > 1:
            return self.get_help()
        if len(command_line) > 0:
            login_pid = command_line[0]
            if not str(login_pid).isdigit():
                return self.get_help(_("Not a PID: {pid}").format(pid=login_pid))
        return self.show_login_session(login_pid)

    def handle_get_jwt_command(self, command_line):
        """ Handle get JWT command. """
        if len(command_line) < 1:
            return self.get_help()
        #init_otpme()
        self.init()
        challenge = command_line[0]
        # Try to get agent connection
        try:
            agent_conn = connections.get("agent")
        except Exception as e:
            msg = _("Error getting agent connection: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        # Try to get username for logged in user from otpme-agent
        username = agent_conn.get_user()
        realm = config.connect_realm
        site = config.connect_site
        return self.get_jwt(username, realm, site, challenge)

    def handle_reneg_command(self):
        """ Handle reneg command. """
        #init_otpme()
        self.init()
        return self.reneg(realm=config.connect_realm,
                            site=config.connect_site)

    def handle_search_command(self, command_line):
        """ Handle search command. """
        if len(command_line) < 1:
            return self.get_help()
        # Init otpme.
        if config.use_api:
            self.init()
        # Get search command.
        search_command = command_line[0:]
        return self.search(command=search_command)

    def read_one_time_pass(self, value, prompt, next_stdin_pass=False):
        """ A JOTP or LOTP given as "-": read it instead.

        On the command line it is in the process list, where every user
        of the machine can read it, and a JOTP joins from anywhere.
        With --stdin-pass it is the line read from stdin; next_stdin_pass
        reads the next line for what --stdin-pass gives otherwise (the
        master password of join).
        """
        if value != "-":
            return value
        if config.read_stdin_pass:
            value = config.stdin_pass
            if next_stdin_pass:
                config.stdin_pass = sys.stdin.readline().replace("\n", "")
        else:
            value = cli.read_pass(prompt=prompt)
        if not value:
            msg = _("Got no one-time password.")
            raise OTPmeException(msg)
        return value

    def handle_join_command(self, object_identifier, command_args):
        """ Handle realm join command. """
        from otpme.lib import filetools
        from otpme.lib import multiprocessing
        from otpme.lib.register import register_modules
        from otpme.lib.backends.file.index import INDEX_DIR
        # Register modules.
        register_modules()
        try:
            host_type = command_args['host_type']
        except Exception:
            host_type = "host"
        try:
            jotp = command_args['jotp']
        except Exception:
            jotp = None
        try:
            host_name = command_args['host_name']
        except Exception:
            host_name = None
        try:
            unit = command_args['unit']
        except Exception:
            unit = None
        # Without a value the defaults of the config are taken, see
        # JoinHandler.join_realm(). The CA, the site certificate and
        # their validity are of the first node of a site alone.
        try:
            host_key_len = command_args['host_key_len']
        except Exception:
            host_key_len = None
        try:
            ca_key_len = command_args['ca_key_len']
        except Exception:
            ca_key_len = None
        try:
            site_key_len = command_args['site_key_len']
        except Exception:
            site_key_len = None
        try:
            ca_valid = command_args['ca_valid']
        except Exception:
            ca_valid = None
        try:
            site_valid = command_args['site_valid']
        except Exception:
            site_valid = None
        # Before anything is written: a key length or a validity that
        # is no number would fail halfway through the join.
        numbers = {
                '--host-key-len'    : host_key_len,
                '--ca-key-len'      : ca_key_len,
                '--site-key-len'    : site_key_len,
                '--ca-valid'        : ca_valid,
                '--site-valid'      : site_valid,
                }
        for x_option, x_value in numbers.items():
            if x_value is None:
                continue
            if isinstance(x_value, bool) \
            or not isinstance(x_value, int) \
            or x_value < 1:
                msg = _("{option} needs a number: {value}")
                msg = msg.format(option=x_option, value=x_value)
                raise OTPmeException(msg)
        try:
            joind_uri = command_args['joind_uri']
        except Exception:
            joind_uri = None
        try:
            trust_site_cert = command_args['trust_site_cert']
        except Exception:
            trust_site_cert = False
        try:
            no_daemon_start = command_args['no_daemon_start']
        except Exception:
            no_daemon_start = False
        try:
            site_cert_fingerprint = command_args['site_cert_fingerprint']
        except Exception:
            site_cert_fingerprint = None
        fingerprint_digest, \
        site_cert_fingerprint = parse_cert_fingerprint(site_cert_fingerprint)

        # Get index module.
        _index = config.get_index_module()

        # Check host status.
        if config.uuid:
            if not _index.status():
                _index.start()
            self.init()
            my_host = backend.get_object(uuid=config.uuid)
            if my_host:
                msg = ("Host is already a realm member.")
                raise OTPmeException(msg)

        # Make sure index is ready.
        if not _index.exists():
            if _index.status():
                _index.stop()
            _index.command("drop")
            _index.command("init")
        if not _index.status():
            _index.start()
        # Make sure cache is started.
        _cache = config.get_cache_module()
        if not _cache.status():
            _cache.start()

        create_db_indexes = False
        index_created_file = os.path.join(INDEX_DIR, ".indexes_created")
        if not os.path.exists(index_created_file):
            create_db_indexes = True

        if isinstance(jotp, int) or isinstance(jotp, float):
            jotp = str(jotp)
        # With --stdin-pass the JOTP is the first line and the master
        # password the second.
        jotp = self.read_one_time_pass(jotp, _("JOTP: "), next_stdin_pass=True)

        # Join realm.
        result = self.join_realm(host_type,
                        domain=object_identifier,
                        host_name=host_name,
                        socket_uri=joind_uri,
                        jotp=jotp, unit=unit,
                        host_key_len=host_key_len,
                        ca_key_len=ca_key_len,
                        site_key_len=site_key_len,
                        ca_valid=ca_valid,
                        site_valid=site_valid,
                        no_daemon_start=no_daemon_start,
                        trust_site_cert=trust_site_cert,
                        create_db_indexes=create_db_indexes,
                        fingerprint_digest=fingerprint_digest,
                        check_site_cert=site_cert_fingerprint)
        if create_db_indexes:
            filetools.touch(index_created_file)
        # Make sure audit loggers are closed.
        multiprocessing.cleanup()
        return result

    def handle_login_command(self, command, subcommand, command_line):
        """ Handle login command. """
        #register_module("otpme.lib.protocols.client.host1")
        #register_module("otpme.lib.protocols.client.agent1")
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        command_args = {}
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=command_line,
                                            command_args=command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))
        try:
            username = command_args['username']
        except Exception:
            username = None
        try:
            node = command_args['node']
        except Exception:
            node = None
        try:
            authorize_host = command_args['authorize_host']
        except Exception:
            authorize_host = True

        result = self.login(username=username,
                        password=self.user_password,
                        authorize_host=authorize_host,
                        node=node)

        return result

    def handle_leave_command(self, object_identifier, command_args):
        """ Handle leave command. """
        from otpme.lib import multiprocessing
        from otpme.lib.register import register_modules
        # Register modules.
        register_modules()
        try:
            lotp = command_args['lotp']
        except Exception:
            lotp = None
        try:
            offline = command_args['offline']
        except Exception:
            offline = False
        try:
            keep_host = command_args['keep_host']
        except Exception:
            keep_host = None
        try:
            keep_data = command_args['keep_data']
        except Exception:
            keep_data = False
        try:
            keep_cache = command_args['keep_cache']
        except Exception:
            keep_cache = False
        try:
            keep_cert = command_args['keep_cert']
        except Exception:
            keep_cert = False

        if keep_data:
            keep_cert = True

        if config.use_api:
            offline = True

        if isinstance(lotp, int) or isinstance(lotp, float):
            lotp = str(lotp)
        lotp = self.read_one_time_pass(lotp, _("LOTP: "))

        if not config.uuid:
            msg = "Host is not a realm member."
            raise OTPmeException(msg)

        # Only a node can be master, and only while the cache that holds
        # the master runs. Asking a cache that is down costs seconds per
        # call (redis retries) to learn nothing.
        host_type = config.host_data['type']
        if host_type == "node":
            _cache = config.get_cache_module()
            if _cache.status() and config.master_node:
                msg = "Master node cannot leave the realm."
                raise OTPmeException(msg)

        if host_type == "node" and stuff.controld_status():
            self.init()
            search_attrs = {
                            'uuid'      : {'value':"*"},
                            'enabled'   : {'value':True},
                        }
            enabled_nodes = backend.search(object_type="node",
                                        attributes=search_attrs,
                                        realm=config.realm,
                                        site=config.site,
                                        return_type="name")
            missing_nodes = []
            member_nodes = multiprocessing.get_dict("member_nodes")
            for node_name in enabled_nodes:
                if node_name == config.host_data['name']:
                    continue
                if node_name in member_nodes:
                    continue
                missing_nodes.append(node_name)
            if missing_nodes:
                missing_nodes = " ".join(missing_nodes)
                msg = f"Please wait for nodes to join the cluster: {missing_nodes}"
                raise OTPmeException(msg)

        # Stop OTPme daemons.
        try:
            stuff.stop_otpme_daemon(kill=True, timeout=1)
        except Exception as e:
            log_msg = _("Failed to stop OTPme daemons: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            self.logger.critical(log_msg)

        # Make sure index is running.
        _index = config.get_index_module()
        if _index.need_start:
            if not _index.status():
                _index.start()
        # Make sure cache is running.
        _cache = config.get_cache_module()
        if not _cache.status():
            _cache.start()

        result = self.leave_realm(domain=object_identifier,
                                    lotp=lotp,
                                    offline=offline,
                                    keep_host=keep_host,
                                    keep_data=keep_data,
                                    keep_cache=keep_cache,
                                    keep_cert=keep_cert)
        return result

    def handle_dump_command(self, command_line):
        """ Handle dump command. """
        try:
            dump_type = command_line[0]
        except Exception:
            dump_type = None
        result = self.daemon_dump(dump_type)
        return result

    def handle_login_benchmark(self, command, subcommand):
        """ Handle login benchmark command. """
        import csv
        from otpme.lib import multiprocessing
        import multiprocessing as py_multiprocessing
        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(command_syntax=command_syntax,
                                        command_line=self.command_line,
                                        command_args=self.command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))
        try:
            nodes = command_args.pop('node')
        except KeyError:
            nodes = []
        try:
            procs = command_args.pop('procs')
        except KeyError:
            procs = None
        if procs is None:
            procs = int(os.cpu_count() / 2)
        try:
            procs = int(procs)
        except ValueError:
            msg = _("--procs needs a number: {procs}")
            msg = msg.format(procs=procs)
            raise OTPmeException(msg) from None
        # No cap at the CPUs: a login mostly waits for the node.
        procs = max(1, procs)
        logout = bool(command_args.pop('logout', False))

        try:
            csv_file = command_args.pop('csv_file')
        except KeyError:
            return self.get_help()
        # All of it checked before a worker starts: a bad line found
        # later ended in a traceback with the workers running.
        try:
            with open(csv_file, newline='', encoding='utf-8') as csvfile:
                csv_data = list(csv.reader(csvfile, delimiter=','))
        except OSError as e:
            msg = _("Unable to read CSV file: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        for line_no, line in enumerate(csv_data, start=1):
            if len(line) < 2 or not line[0] or not line[1]:
                msg = _("Line {line_no}: need username,password.")
                msg = msg.format(line_no=line_no)
                raise OTPmeException(msg)
        if not csv_data:
            msg = _("No logins in CSV file: {csv_file}")
            msg = msg.format(csv_file=csv_file)
            raise OTPmeException(msg)

        register_module("otpme.lib.multiprocessing")
        task_queue = py_multiprocessing.Queue(maxsize=procs * 2)
        result_queue = py_multiprocessing.Queue()
        # Set when the clock is stopped: the logouts are not measured.
        logout_event = py_multiprocessing.Event()
        counter_lock = py_multiprocessing.Lock()
        login_counter_value = py_multiprocessing.Value('i', 0)
        # Shared start_time so the parent can initialise the clock *after*
        # all workers have been spawned — forked children would otherwise
        # see a stale value that includes worker-spawn time and skew the
        # reported throughput.
        start_time_value = py_multiprocessing.Value('d', 0.0)
        login_counter = 0
        login_count = len(csv_data)

        def login_worker():
            multiprocessing.atfork(quiet=True)
            # A multiprocessing.Queue hands its items to a feeder thread,
            # and we leave through os._exit() (hard_exit below), which
            # does not wait for it. Whatever it has not written by then
            # is lost, and the parent waits for those results for good.
            def flush_result_queue():
                result_queue.close()
                result_queue.join_thread()
            multiprocessing.register_at_exit(flush_result_queue)
            sessions = []
            while True:
                job = task_queue.get()
                if job is None:
                    break
                username = job[0]
                password = job[1]
                node = job[2]
                config.use_ssh_agent = False
                config.use_smartcard = False
                method_kwargs = {
                    'username': username,
                    'password': password,
                    'start_otpme_agent': False,
                    'cache_login_tokens': False,
                    'mount_shares': False,
                    'check_login_status': False,
                    'add_agent_session': False,
                    'add_login_session': False,
                    'save_offline_token': False,
                    'send_password': True,
                    'request_token': False,
                    'node': node,
                }
                error = None
                try:
                    self.login(**method_kwargs)
                except Exception as e:
                    error = str(e)
                else:
                    if logout:
                        # Missing pieces are the logout's error, a
                        # KeyError here would end the worker and the
                        # parent would wait for its results for good.
                        login_response = self.login_response
                        auth_response = login_response.get('auth_response') or {}
                        sessions.append((username, node,
                                        auth_response.get('slp'),
                                        login_response.get('realm'),
                                        login_response.get('site')))
                finally:
                    with counter_lock:
                        now = time.monotonic()
                        login_counter_value.value += 1
                        per_login_time = (now - start_time_value.value) / login_counter_value.value
                        user_text = username
                        if node:
                            user_text = f"{username} ({node})"
                        if error:
                            msg = _("Login failed: {user}: {error} ({seconds:.2f})")
                            msg = msg.format(user=user_text, error=error,
                                            seconds=per_login_time)
                        else:
                            msg = _("Login finished: {user} ({seconds:.2f})")
                            msg = msg.format(user=user_text,
                                            seconds=per_login_time)
                        message(msg)
                    result_queue.put(("login", username, error))
            if logout:
                logout_event.wait()
                for username, node, slp, realm, site in sessions:
                    try:
                        self.benchmark_logout(username, node, slp, realm, site)
                    except Exception as e:
                        result_queue.put(("logout", username, str(e)))
                    else:
                        result_queue.put(("logout", username, None))
            # Cleanup on exit.
            try:
                multiprocessing.cleanup()
            except Exception:
                pass

        worker_procs = []
        worker_count = min(procs, login_count)
        for _x in range(worker_count):
            worker = multiprocessing.start_process(name="login_benchmark",
                                                    target=login_worker,
                                            hard_exit=True,
                                                    daemon=True,
                                                    start=True)
            worker_procs.append(worker)

        # Start the clock now that all workers are up.
        start_time = time.monotonic()
        start_time_value.value = start_time

        node_counter = 0
        nodes_count = len(nodes)
        for line in csv_data:
            username = line[0]
            password = line[1]
            if nodes:
                node = nodes[node_counter]
            else:
                node = None
            task_queue.put((username, password, node))
            node_counter += 1
            if node_counter >= nodes_count:
                node_counter = 0

        for _x in range(worker_count):
            task_queue.put(None)

        failed = 0
        while login_counter < login_count:
            _result_type, username, error = result_queue.get()
            login_counter += 1
            if error:
                failed += 1

        now = time.monotonic()
        duration = now - start_time
        if duration == 0:
            logins_per_second = 0
        else:
            logins_per_second = login_counter / duration
        msg = _("Logins: {count}, failed: {failed}, requests/second: {rate:.2f}")
        msg = msg.format(count=login_counter, failed=failed,
                        rate=logins_per_second)
        message(msg)

        if logout:
            logout_event.set()
            logout_count = login_count - failed
            logout_failed = 0
            for _x in range(logout_count):
                _result_type, username, error = result_queue.get()
                if error:
                    logout_failed += 1
                    msg = _("Logout failed: {user}: {error}")
                    msg = msg.format(user=username, error=error)
                    error_message(msg)
            msg = _("Logged out: {count}, failed: {failed}")
            msg = msg.format(count=logout_count - logout_failed,
                            failed=logout_failed)
            message(msg)
            failed += logout_failed

        for worker in worker_procs:
            worker.join()

        # So a script running it sees that something went wrong.
        if failed:
            raise OTPmeException()

    def benchmark_logout(self, username, node, slp, realm, site):
        """ Log out a session of login_benchmark, without otpme-agent,
        the way otpme-agent does it: with the SLP at authd. """
        if not slp or not realm or not site:
            msg = _("Got no session to log out.")
            raise OTPmeException(msg)
        auth_conn = connections.get(daemon="authd",
                                    username=username,
                                    realm=realm,
                                    site=site,
                                    node=node,
                                    slp=slp,
                                    login=False,
                                    logout=True,
                                    use_agent=False,
                                    auto_auth=False,
                                    autoconnect=True,
                                    allow_untrusted=True,
                                    endpoint=False)
        try:
            logout_message = auth_conn.authenticate()
        finally:
            auth_conn.close()
        if not logout_message:
            msg = _("User logout failed: {message}")
            msg = msg.format(message=logout_message)
            raise OTPmeException(msg)

    def handle_mass_object_add(self, command, subcommand):
        """ Handle mass object add command. """
        import csv
        from otpme.lib.register import register_modules
        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(command_syntax=command_syntax,
                                        command_line=self.command_line,
                                        command_args=self.command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))
        csv_file = command_args.pop('csv_file')
        try:
            with open(csv_file, newline='', encoding='utf-8') as csvfile:
                reader = csv.reader(csvfile, delimiter=';')
                csv_data = list(reader)
        except Exception as e:
            msg = _("Error reading CSV file: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        if config.use_api:
            register_modules()
        self.init()
        mgmt_client = self.get_mgmt_client()
        mgmt_cmd = "mass_object_add"
        # Enable force to prevent asking user for cross-site operations.
        config.force = True
        command_args['csv_data'] = csv_data
        status, \
        response = mgmt_client.send(command=mgmt_cmd,
                                command_args=command_args,
                                client_type="CLIENT")
        if status == False:
            raise OTPmeException(response)
        return response

    def handle_dump_index_command(self, command_line):
        """ Handle dump index command. """
        if len(command_line) < 1:
            return self.get_help()
        object_id = command_line[0]
        return self.dump_index(object_id)

    def handle_delete_object_command(self, command_line):
        """ Handle delete object command. """
        if len(command_line) < 1:
            return self.get_help()
        object_id = command_line[0]
        return self.delete_object(object_id)

    def handle_duplicate_ids_command(self, command, subcommand):
        """ Handle check duplicate IDs command. """
        from otpme.lib.register import register_modules
        # Register modules.
        register_modules()
        if len(self.command_line) < 1:
            return self.get_help()
        self.init()
        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(command_syntax=command_syntax,
                                        command_line=self.command_line,
                                        command_args=self.command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))
        mgmt_client = self.get_mgmt_client()
        command = "check_duplicate_ids"
        command_args['subcommand'] = command_args['object_type']
        status, \
        response = mgmt_client.send_command(command=command,
                                    command_args=command_args,
                                    client_type="CLIENT")
        if status is False:
            raise OTPmeException(response)
        return response


    def handle_dump_object_command(self, command_line):
        """ Handle dump object command. """
        if len(command_line) < 1:
            return self.get_help()
        object_id = command_line[0]
        return self.dump_object(object_id)

    def handle_update_host_keys_command(self, command, command_line):
        """ Take over the public keys of hosts whose key changed.

        The sync writes down the key of a host it has not seen before,
        and leaves one that differs from what is written down where it
        is (host_key_pins.py). This is where somebody says yes to the
        new one, and nothing else does.

        The keys come off the host objects, which is where the sync put
        them: nothing is parked in between, so what is shown is the tree
        as it is now and not what some sync saw.

        Shown before anything is changed, with both fingerprints, and
        what is shown is what will be taken over.
        """
        from otpme.lib import cli
        from otpme.lib import help
        from otpme.lib import host_key_pins
        help_dict = help.get_cmd_help(command)
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(
                                command_syntax=help_dict['update_host_keys']['cmd'],
                                command_line=list(command_line))
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            return self.get_help(str(e))
        list_only = bool(command_args.get('list_only'))
        if config.system_user() != "root":
            # Root for the looking as well: the keys come off the host
            # objects, which means reading the tree here, and the
            # backend wants the master key -- which is only read for
            # root and for the OTPme user.
            msg = _("You must be root to look at or update host keys.")
            raise OTPmeException(msg)
        # The tree itself, not hostd: there is no asking hostd for an
        # object, and the keys of every host are what this is about.
        # Which is why it is root's -- see above. Set up before the
        # check below: host_data (otpme.lib.host) is filled out of our
        # own object, and writes our type to its file for those who may
        # not read the tree (see host.update_data()). Before, it said
        # None here on every host, and the file was never written.
        register_module("otpme.lib.host")
        register_module("otpme.lib.classes.host")
        register_module("otpme.lib.classes.node")
        self.init(use_backend=True)
        if not config.uuid:
            msg = _("Host is not a realm member.")
            raise OTPmeException(msg)
        # A node first: switching the parameter on would change nothing
        # there.
        if config.host_data['type'] != "host":
            msg = _("Host keys are pinned on hosts only.")
            raise OTPmeException(msg)
        if not config.pin_host_keys:
            msg = _("Host keys are not pinned here. See PIN_HOST_KEYS in otpme.conf(5).")
            raise OTPmeException(msg)

        only_host = command_args.get('host_name')
        hosts = backend.search(object_types=["host", "node"],
                            attribute="uuid",
                            value="*",
                            return_type="instance")
        if not hosts:
            return _("No host here to take a key from.")
        # A name nobody has: "No host key changed" read as if all was
        # well with a host that is not there.
        if only_host and only_host not in [x.name for x in hosts]:
            msg = _("Unknown host: {host}")
            msg = msg.format(host=only_host)
            raise OTPmeException(msg)

        table_headers = [
                    "host",
                    "written down",
                    "wants to be",
                    ]
        table = PrettyTable(table_headers,
                            header_style="title",
                            vrules=NONE,
                            hrules=FRAME)
        table.align = "l"
        table.padding_width = 0
        table.right_padding_width = 1

        take_over = {}
        for x_host in sorted(hosts, key=lambda x: x.name):
            if only_host and x_host.name != only_host:
                continue
            new_key = x_host.public_key
            if not new_key:
                continue
            pinned = host_key_pins.get_pin(x_host.uuid)
            # A key that is already the one we hold the host to is
            # nothing to say yes to. One that is not is shown, and that
            # includes a host with nothing written down yet: the sync
            # writes those, and this is what gets a realm that was
            # running before PIN_HOST_KEYS was switched on its keys
            # without waiting for one.
            if pinned is not None and pinned == new_key.strip():
                continue
            take_over[x_host.uuid] = new_key
            table.add_row([
                        x_host.name,
                        host_key_pins.fingerprint(pinned),
                        host_key_pins.fingerprint(new_key),
                        ])
        # The pins of hosts that are gone. Only here: the sync takes no
        # pin away, see host_key_pins.py.
        if not only_host:
            known = set(x.uuid for x in hosts)
            pins = host_key_pins.all_pins()
            for host_uuid in sorted(pins):
                if host_uuid in known:
                    continue
                take_over[host_uuid] = None
                table.add_row([
                            host_uuid,
                            host_key_pins.fingerprint(pins[host_uuid]),
                            _("gone, remove"),
                            ])
        if not take_over:
            if only_host:
                msg = _("No host key changed for: {host}")
                msg = msg.format(host=only_host)
                return msg
            return _("No host key changed.")

        message(table.get_string(border=True, fields=table_headers))
        if list_only:
            return ""
        if not config.force:
            msg = _("Hold these hosts to the keys above?: ")
            answer = cli.user_input(msg)
            if str(answer).lower() != "y":
                return _("Nothing changed.")

        done = []
        for host_uuid in sorted(take_over):
            if take_over[host_uuid] is None:
                host_key_pins.del_pin(host_uuid)
            else:
                host_key_pins.write_pin(host_uuid, take_over[host_uuid])
            done.append(host_uuid)
        msg = _("Host keys updated: {count}")
        msg = msg.format(count=len(done))
        return msg

    def handle_update_user_keys_command(self, command, command_line):
        """ Take over the encrypt keys of users whose key changed.

        The same as update_host_keys for the keys otpme-pass encrypts
        for, see user_key_pins.py. The keys come out of the index of
        this host's copy of the tree, one search for all users, which
        is what the sync wrote with the objects.

        It also removes the pins of users that are gone. Nothing else
        does: the sync takes no pin away.
        """
        from otpme.lib import cli
        from otpme.lib import help
        from otpme.lib import host_key_pins
        from otpme.lib import user_key_pins
        help_dict = help.get_cmd_help(command)
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(
                                command_syntax=help_dict['update_user_keys']['cmd'],
                                command_line=list(command_line))
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            return self.get_help(str(e))
        list_only = bool(command_args.get('list_only'))
        if config.system_user() != "root":
            # Root for the looking as well, see update_host_keys.
            msg = _("You must be root to look at or update user keys.")
            raise OTPmeException(msg)
        # Set up before the check below, see update_host_keys.
        register_module("otpme.lib.host")
        register_module("otpme.lib.classes.host")
        register_module("otpme.lib.classes.node")
        register_module("otpme.lib.classes.user")
        self.init(use_backend=True)
        if not config.uuid:
            msg = _("Host is not a realm member.")
            raise OTPmeException(msg)
        # A node first, see update_host_keys.
        if config.host_data['type'] != "host":
            msg = _("User keys are pinned on hosts only.")
            raise OTPmeException(msg)
        if not config.pin_user_keys:
            msg = _("User keys are not pinned here. See PIN_USER_KEYS in otpme.conf(5).")
            raise OTPmeException(msg)

        only_user = command_args.get('user_name')
        result = backend.search(object_type="user",
                                attribute="uuid",
                                value="*",
                                return_attributes=['name', 'encrypt_public_key'])
        # A name nobody has, see update_host_keys.
        if only_user and only_user not in [x['name'] for x in result.values()]:
            msg = _("Unknown user: {user}")
            msg = msg.format(user=only_user)
            raise OTPmeException(msg)

        table_headers = [
                    "user",
                    "written down",
                    "wants to be",
                    ]
        table = PrettyTable(table_headers,
                            header_style="title",
                            vrules=NONE,
                            hrules=FRAME)
        table.align = "l"
        table.padding_width = 0
        table.right_padding_width = 1

        take_over = {}
        for user_uuid in sorted(result, key=lambda x: result[x]['name']):
            user_name = result[user_uuid]['name']
            if only_user and user_name != only_user:
                continue
            new_key = result[user_uuid].get('encrypt_public_key')
            if isinstance(new_key, list):
                new_key = new_key[0] if new_key else None
            if not new_key:
                continue
            pinned = user_key_pins.get_pin(user_uuid)
            # One that is already the key we hold the user to is nothing
            # to say yes to; one with nothing written down yet is.
            if pinned is not None and pinned == new_key.strip():
                continue
            take_over[user_uuid] = new_key
            table.add_row([
                        user_name,
                        host_key_pins.fingerprint(pinned),
                        host_key_pins.fingerprint(new_key),
                        ])
        # The pins of users that are gone.
        if not only_user:
            pins = user_key_pins.all_pins()
            for user_uuid in sorted(pins):
                if user_uuid in result:
                    continue
                take_over[user_uuid] = None
                table.add_row([
                            user_uuid,
                            host_key_pins.fingerprint(pins[user_uuid]),
                            _("gone, remove"),
                            ])
        if not take_over:
            if only_user:
                msg = _("No user key changed for: {user}")
                msg = msg.format(user=only_user)
                return msg
            return _("No user key changed.")

        message(table.get_string(border=True, fields=table_headers))
        if list_only:
            return ""
        if not config.force:
            msg = _("Hold these users to the keys above?: ")
            answer = cli.user_input(msg)
            if str(answer).lower() != "y":
                return _("Nothing changed.")

        done = []
        for user_uuid in sorted(take_over):
            if take_over[user_uuid] is None:
                user_key_pins.del_pin(user_uuid)
            else:
                user_key_pins.write_pin(user_uuid, take_over[user_uuid])
            done.append(user_uuid)
        msg = _("User keys updated: {count}")
        msg = msg.format(count=len(done))
        return msg

    def handle_force_sync_command(self, command_line):
        """ Handle force sync command. """
        if len(command_line) < 1:
            return self.get_help()
        object_id = command_line[0]
        return self.force_sync(object_id)

    def handle_logout_mschap_command(self, command_line):
        """ Handle gen logout MSCHAP command. """
        if len(command_line) < 2:
            return self.get_help()

        username = command_line[0]
        password = command_line[1]

        mschap_data = self.gen_logout_mschap(username, password)

        nt_key = mschap_data['nt_key']
        challenge = mschap_data['challenge']
        response = mschap_data['response']

        result = []
        result.append(f"NT_KEY: {nt_key}")
        result.append(f"MSCHAP_CHALLENGE: {challenge}")
        result.append(f"MSCHAP_RESPONSE: {response}")

        return "\n".join(result)

    def handle_gen_logout_command(self, command_line):
        """ Handle gen logout command. """
        if len(command_line) < 2:
            return self.get_help()
        username = command_line[0]
        password = command_line[1]
        return self.gen_logout(username, password)

    def handle_gen_refresh_command(self, command_line):
        """ Handle gen refresh command. """
        if len(command_line) < 2:
            return self.get_help()
        username = command_line[0]
        password = command_line[1]
        srp = self.gen_refresh(username, password)
        return srp

    def handle_refresh_mschap_command(self, command_line):
        """ Handle refresh MSCHAP command. """
        if len(command_line) < 2:
            return self.get_help()

        username = command_line[0]
        password = command_line[1]

        mschap_data = self.gen_refresh_mschap(username, password)

        nt_key = mschap_data['nt_key']
        challenge = mschap_data['challenge']
        response = mschap_data['response']

        result = []
        result.append(f"NT_KEY: {nt_key}")
        result.append(f"MSCHAP_CHALLENGE: {challenge}")
        result.append(f"MSCHAP_RESPONSE: {response}")

        return "\n".join(result)

    def handle_gen_mschap_command(self, command_line):
        """ Handle gen MSCHAP command. """
        if len(command_line) < 2:
            return self.get_help()

        username = command_line[0]
        password = command_line[1]

        mschap_data = self.gen_mschap(username, password)
        if not mschap_data:
            return ""

        nt_key = mschap_data['nt_key']
        challenge = mschap_data['challenge']
        response = mschap_data['response']

        result = []
        result.append(f"NT_KEY: {nt_key}")
        result.append(f"MSCHAP_CHALLENGE: {challenge}")
        result.append(f"MSCHAP_RESPONSE: {response}")

        return "\n".join(result)

    def handle_gen_motp_command(self, command_line):
        """ Handle gen MOTP command. """
        if len(command_line) < 3:
            return self.get_help()

        # Numbers, said as such: int() of anything else ended in a
        # traceback.
        for x_value in command_line[:1] + command_line[3:4]:
            if not x_value.isdigit():
                msg = _("Not a number: {value}")
                msg = msg.format(value=x_value)
                return self.get_help(msg)

        if len(command_line) >= 4:
            otp_count = int(command_line[3])
        else:
            otp_count = 1

        # The 10 second step. Not by cutting the last digit off the
        # string: of a time below 10 that left nothing to make a number
        # of. And not step 0, which motp.generate() takes for "now".
        epoch_time = int(command_line[0]) // 10
        if epoch_time == 0:
            msg = _("Not a time: {value}")
            msg = msg.format(value=command_line[0])
            return self.get_help(msg)
        secret = command_line[1]
        pin = command_line[2]

        otps = self.gen_motp(epoch_time=epoch_time,
                            secret=secret, pin=pin,
                            otp_count=otp_count,
                            otp_len=6)
        if not otps:
            return ""

        if otp_count == 1:
            return otps
        otp_list = "\n".join(otps)

        return otp_list

    def handle_import_command(self, command, subcommand):
        """ Handle import command. """
        from otpme.lib import filetools
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        local_command_args = {}
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            local_command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=self.command_line,
                                            command_args=local_command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))

        try:
            password = local_command_args['password']
        except Exception:
            password = None
        filename = object_identifier

        # xxxxxxxxxxxxxxx
        # FIXME: how to im-/export complete user (e.g. with tokens?)
        try:
            file_content = filetools.read_file(filename)
        except Exception as e:
            msg = _("Error reading object config: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        # What otpme-<type> export writes. Anything else ended in a
        # traceback.
        try:
            object_config = json.loads(file_content)
            object_id = object_config.pop('OID')
        except Exception as e:
            msg = _("Not an exported object config: {file}")
            msg = msg.format(file=filename)
            raise OTPmeException(msg) from e

        return self.import_object(object_config,
                                object_id=object_id,
                                password=password)

    def handle_sync_status_command(self, sync_type=None):
        """ Handle get sync status command. """
        register_module('otpme.lib.host')
        self.init()
        # Not joined there is no host data: it ended in KeyError: 'type'.
        if not config.uuid:
            msg = _("Host is not a realm member.")
            raise OTPmeException(msg)
        response = []
        host_type = config.host_data['type']
        sync_status = self.get_sync_status()
        for realm in sorted(sync_status):
            for site in sorted(sync_status[realm]):
                for _sync_type in sorted(sync_status[realm][site]):
                    if sync_type is not None:
                        if _sync_type != sync_type:
                            continue
                    if host_type == "node":
                        if realm == config.realm:
                            if site == config.site:
                                if _sync_type == "objects":
                                    continue
                    try:
                        status = sync_status[realm][site][_sync_type]['status']
                    except Exception:
                        continue
                    try:
                        last_run = sync_status[realm][site][_sync_type]["last_run"]
                    except Exception:
                        last_run = 0
                    try:
                        last_failed = sync_status[realm][site][_sync_type]["last_failed"]
                    except Exception:
                        last_failed = 0
                    try:
                        progress = sync_status[realm][site][_sync_type]["progress"]
                    except Exception:
                        progress = 0

                    running_age = "-"
                    failed_age = "-"
                    if last_run:
                        # Get time since sync started.
                        x = int(time.time() - last_run)
                        # Make it human readable.
                        running_age = str(datetime.timedelta(seconds=x))

                    if last_failed:
                        # Get time since sync started.
                        x = int(time.time() - last_failed)
                        # Make it human readable.
                        failed_age = str(datetime.timedelta(seconds=x))

                    if last_run != 0:
                        # Get time since last run.
                        last_run = datetime.datetime.fromtimestamp(last_run)
                        last_run = last_run.strftime('%H:%M:%S %d.%m.%Y')
                        sync_time = last_run
                    else:
                        sync_time = "Never synced"

                    x = f"/{realm}/{site}: {_sync_type}: {sync_time}"
                    if status == "running":
                        if progress > 0:
                            x = f"{x} ({progress:.2f}% running since {running_age})"
                        else:
                            x = f"{x} (running since {running_age})"
                    elif status == "disabled":
                        x = f"{x} ({status})"
                    elif status == "failed":
                        x = f"{x} (last failed: {failed_age})"
                    else:
                        x = f"{x} ({running_age})"

                    response.append(x)

        return "\n".join(response)

    def handle_sync_command(self, command_line, command, subcommand):
        """ Handle sync command. """
        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(command_syntax=command_syntax,
                                        command_line=command_line,
                                        command_args=self.command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))

        # Get sync parameters.
        try:
            sync_type = command_args['sync_type']
        except Exception:
            sync_type = None
        try:
            realm = command_args['realm']
        except Exception:
            realm = None
        try:
            request_site_cert = command_args['request_site_cert']
        except Exception:
            request_site_cert = False
        try:
            site = command_args['site']
        except Exception:
            site = None

        if subcommand == "resync":
            resync = True
        else:
            resync = False

        # Options the sync type does not use were taken and dropped.
        if request_site_cert and sync_type != "sites":
            msg = _("--request-site-cert works with the sync type sites only.")
            return self.get_help(msg)
        if realm or site:
            if sync_type != "objects" and not (resync and sync_type is None):
                msg = _("--realm and --site work with the sync type objects only.")
                return self.get_help(msg)

        result = self.start_sync(sync_type,
                            resync=resync,
                            realm=realm,
                            site=site,
                            request_site_cert=request_site_cert)
        return result

    def handle_sign_command(self, command, subcommand, command_line):
        # Register required object types.
        register_module('otpme.lib.classes.user')
        register_module('otpme.lib.classes.role')
        # Examples
        # we want users to access this node to be in the role "verwaltung"
        # we trust the user root that she only adds users that are allowed to the role "verwaltung"
        #   - otpme-tool add_signer --signer-type token --tag "role|realm.tld/site/verwaltung" "user|realm.tld/root"
        # we allow only the user test1 to login with a token that was signed for the node node1.
        #   - otpme-tool add_signer --signer-type token --tag "node|realm.tld/site/node1" --tag "user|realm.tld/test1" "user|realm.tld/root"
        # trust any auth_script signed by any member of the manager role.
        #   - otpme-tool add_signer --signer-type auth_script "role|realm.tld/site/manager"
        # trust scripts signed by the root user for the site site.
        #   - otpme-tool add_signer --signer-type auth_script --tag "site|realm.tld/site" "user|realm.tld/root"
        # trust only key scripts signed by the user itself
        #   - otpme-tool add_signer --signer-type key_script "user|realm.tld/test1"

        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(command_syntax=command_syntax,
                                        command_line=command_line,
                                        command_args=self.command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            # An exception without a message went on with no args.
            return self.get_help(str(e) or None)

        if config.system_user() != "root":
            command_args['private'] = True
            command_args['username'] = config.system_user()

        command_method = getattr(self, subcommand)

        return command_method(**command_args)

    def handle_do_sync_command(self, command, subcommand, command_line):
        """ Handle do sync command. """
        from otpme.lib.register import register_modules
        # Register modules.
        register_modules()
        if config.system_user() != "root":
            msg = _("You must be root for this command.")
            raise OTPmeException(msg)
        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(command_syntax=command_syntax,
                                        command_line=command_line,
                                        command_args=self.command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))

        sync_type = object_identifier
        try:
            realm = command_args['realm']
        except Exception:
            realm = config.realm
        try:
            site = command_args['site']
        except Exception:
            site = config.site
        try:
            resync = command_args['resync']
        except Exception:
            resync = False
        try:
            offline = command_args['offline']
        except Exception:
            offline = False
        try:
            ignore_changed_objects = command_args['ignore_changed_objects']
        except Exception:
            ignore_changed_objects = False
        try:
            sync_older_objects = command_args['sync_older_objects']
        except Exception:
            sync_older_objects = False
        try:
            remove_orphan_objects = command_args['remove_orphan_objects']
        except Exception:
            remove_orphan_objects = False
        request_site_cert = command_args.get('request_site_cert', False)

        # Taken and dropped otherwise.
        if request_site_cert and sync_type != "sites":
            msg = _("--request-site-cert works with the sync type sites only.")
            return self.get_help(msg)

        # Init in API mode because hostd may not be running when
        # doing manual sync.
        config.use_api = True
        # Init otpme.
        #init_otpme(use_backend=True)
        self.init(use_backend=True)

        sync_last_used = False
        host_type = config.host_data['type']
        if host_type == "node":
            sync_last_used = True
            # Who it is decides what we may take over, see
            # validate_received_object().
            if sync_type == "sites" and not config.get_master_node():
                msg = _("No master node known. Are the OTPme daemons running?")
                raise OTPmeException(msg)
        sync_status = self.do_sync(sync_type=sync_type,
                    realm=realm,
                    site=site,
                    resync=resync,
                    offline=offline,
                    sync_last_used=sync_last_used,
                    sync_older_objects=sync_older_objects,
                    remove_orphan_objects=remove_orphan_objects,
                    ignore_changed_objects=ignore_changed_objects,
                    request_site_cert=request_site_cert,
                    # Only the daemons know it.
                    need_cluster_status=False)
        if sync_status is False:
            msg = "Sync failed."
            raise OTPmeException(msg)
        return

    def gen_user_keys(self, username, password=None, key_len=None,
                      sign_algo="rsa", encrypt_algo="rsa"):
        """ Generate both user key pairs (sign + encrypt) via key_script.
        Returns a dict suitable for user.gen_keys's client-mode response. """
        def _run_one(algo):
            script_command = [ "gen_keys" ]
            script_options = [ "--algo", algo ]
            if key_len is not None:
                script_options += [ "-b", str(key_len) ]
            try:
                script_status, \
                script_stdout, \
                script_stderr, \
                script_pid = stuff.run_key_script(username=username,
                                                key_pass=password, call=False,
                                                script_command=script_command,
                                                script_options=script_options)
            except Exception as e:
                config.raise_exception()
                msg = _("Failed to run key script: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e

            if isinstance(script_stdout, bytes):
                script_stdout = script_stdout.decode()
            if isinstance(script_stderr, bytes):
                script_stderr = script_stderr.decode()

            if script_status != 0:
                output = script_stderr or script_stdout
                msg = _("Error running key script: {output}")
                msg = msg.format(output=output)
                raise OTPmeException(msg)
            if not script_stdout:
                raise OTPmeException(_("Got no keys from script."))
            try:
                priv = script_stdout.split(" ")[0]
                pub = script_stdout.split(" ")[1].replace("\n", "")
            except Exception:
                raise OTPmeException(
                    _("Unable to parse private/public key from script.")
                ) from None
            return priv, pub

        try:
            sign_priv, sign_pub = _run_one(sign_algo)
            enc_priv, enc_pub = _run_one(encrypt_algo)
        except OTPmeException as e:
            return {'status': False, 'message': str(e)}
        return {
            'status'                : True,
            'message'               : 'ok',
            'sign_private_key'      : sign_priv,
            'sign_public_key'       : sign_pub,
            'encrypt_private_key'   : enc_priv,
            'encrypt_public_key'    : enc_pub,
            'sign_key_type'         : sign_algo,
            'encrypt_key_type'      : encrypt_algo,
        }

    def show_offline_token(self, token_id=None, show_secret=False):
        """ The offline tokens of the user who runs this.

        With <token_id> what the token keeps for an offline login: the
        secret of an HOTP token, the password hash of a password token.
        Only with <show_secret>, else it says which there are: a secret
        on the screen ends up in a scrollback or a screenshot.
        """
        from otpme.lib.offline_token import OfflineToken
        username = config.system_user()
        # As the user the offline tokens are out of reach: hostd lists
        # them, and what a token keeps is for root alone.
        if not OfflineToken.can_access_tokens():
            if token_id:
                msg = _("Only root may show what an offline token keeps.")
                raise OTPmeException(msg)
            offline_data = self.offline_token_via_hostd("show_offline_tokens")
            return pprint.pformat(offline_data)
        offline_token = OfflineToken()
        try:
            offline_token.set_user(user=username)
        except Exception as e:
            msg = _("Error initializing offline tokens: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        if not offline_token.status():
            msg = _("No offline tokens saved.")
            raise OTPmeException(msg)
        offline_token.load()
        offline_tokens = offline_token.get()
        if token_id:
            # An id that is not there printed the whole list, as if all
            # was well.
            if token_id not in offline_tokens:
                msg = _("Unknown offline token: {object_id}")
                msg = msg.format(object_id=token_id)
                raise OTPmeException(msg)
            offline_data = offline_tokens[token_id].get_offline_data()
            if not show_secret:
                hidden = _("(hidden, --show-secret shows it)")
                offline_data = {x: hidden for x in offline_data}
            return pprint.pformat(offline_data)
        offline_data = {'offline_tokens_pinned':offline_token.pinned}
        for key in offline_tokens:
            offline_data[key] = offline_tokens[key].rel_path
        return pprint.pformat(offline_data)

    def offline_token_via_hostd(self, command):
        """ An offline token command of the user, done by hostd. """
        hostd_conn = connections.get("hostd")
        try:
            return hostd_conn.offline_token_command(command, config.system_user())
        finally:
            hostd_conn.close()

    def pin_offline_token(self):
        from otpme.lib.offline_token import OfflineToken
        if not OfflineToken.can_access_tokens():
            return self.offline_token_via_hostd("pin_offline_token")
        username = config.system_user()
        offline_token = OfflineToken()
        try:
            offline_token.set_user(user=username)
        except Exception as e:
            msg = _("Error initializing offline tokens: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        if not offline_token.status():
            msg = _("No offline tokens saved.")
            raise OTPmeException(msg)
        if offline_token.pinned:
            msg = _("Offline tokens already pinned.")
            raise OTPmeException(msg)
        offline_token.pin()
        msg = _("Offline tokens successfully pinned.")
        return msg

    def unpin_offline_token(self):
        from otpme.lib.offline_token import OfflineToken
        if not OfflineToken.can_access_tokens():
            return self.offline_token_via_hostd("unpin_offline_token")
        username = config.system_user()
        offline_token = OfflineToken()
        try:
            offline_token.set_user(user=username)
        except Exception as e:
            msg = _("Error initializing offline tokens: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        if not offline_token.status():
            msg = _("No offline tokens saved.")
            raise OTPmeException(msg)
        if not offline_token.pinned:
            msg = _("Offline tokens not pinned.")
            raise OTPmeException(msg)
        offline_token.unpin()
        msg = _("Offline tokens successfully unpinned.")
        return msg

    def get_script_uuid(self, script_path, realm=None, site=None):
        """ Get OTPme script UUID. """
        #from otpme.lib.register import register_modules
        ## Register modules.
        #register_modules()
        register_module("otpme.lib.classes.script")
        if realm is None:
            realm = config.realm
        if site is None:
            site = config.site
        # Get script OID. The unit is all before the last "/": a unit in
        # a unit is a path too (linux/scripts/login.sh), and split("/")
        # gave a ValueError for it.
        if "/" not in script_path:
            msg = _("Script path is not unit/name: {script_path}")
            msg = msg.format(script_path=script_path)
            raise OTPmeException(msg)
        script_unit, script_name = script_path.rsplit("/", 1)
        x_oid = oid.get(object_type="script",
                        realm=realm,
                        site=site,
                        unit=script_unit,
                        name=script_name)
        # Get script UUID.
        try:
            script_uuid = self.get_uuid_by_oid(x_oid.full_oid)
        except Exception as e:
            config.raise_exception()
            msg = _("Error getting script UUID: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        return script_uuid

    def get_user_key_script(self, username, **kwargs):
        """ Get users key script. """
        # Get key script name.
        try:
            script_path, \
            script_opts = self.get_user_key_script_path(username=username, **kwargs)
        except Exception as e:
            config.raise_exception()
            msg = _("Error getting user key script path: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        if not script_path:
            return None, None, None, None
        log_msg = _("Reading users key script...", log=True)[1]
        self.logger.debug(log_msg)
        # Get key script.
        try:
            script = self.get_script(script_path=script_path, **kwargs)
        except Exception as e:
            msg = _("Error getting user key script: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        # Get key script signatures.
        try:
            script_signs = self.get_script_sign(script_path=script_path,
                                                username=username,
                                                **kwargs)
        except Exception as e:
            msg = _("Error getting key script signatures: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        # Get key script UUID.
        try:
            script_uuid = self.get_script_uuid(script_path=script_path, **kwargs)
        except Exception as e:
            config.raise_exception()
            msg = _("Error getting key script UUID: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        return script_path, script_opts, script_uuid, script_signs, script

    def get_user_ssh_script(self, username, **kwargs):
        """ Get users SSH script. """
        # Get SSH script name.
        try:
            script_path, \
            script_opts = self.get_user_ssh_script_path(username=username, **kwargs)
        except Exception as e:
            config.raise_exception()
            msg = _("Error getting user SSH script path: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        if not script_path:
            return None, None, None, None
        log_msg = _("Reading users SSH script...", log=True)[1]
        self.logger.debug(log_msg)
        # Get SSH script.
        try:
            script = self.get_script(script_path=script_path, **kwargs)
        except Exception as e:
            msg = _("Error getting user SSH script: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        # Get SSH script signatures.
        try:
            script_signs = self.get_script_sign(script_path=script_path,
                                                username=username,
                                                **kwargs)
        except Exception as e:
            msg = _("Error getting SSH script signatures: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        # Get SSH script UUID.
        try:
            script_uuid = self.get_script_uuid(script_path=script_path, **kwargs)
        except Exception as e:
            config.raise_exception()
            msg = _("Error getting SSH script UUID: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        return script_path, script_opts, script_uuid, script_signs, script

    def get_ssh_agent(self):
        """ Get SSH agent instance e.g. to start agent. """
        from otpme.lib.classes.ssh_agent import SSHAgent
        # Get login user.
        login_user = config.login_user
        # Try to get SSH agent script.
        ssh_agent_script_path, \
        ssh_agent_script_opts, \
        ssh_agent_script_uuid, \
        ssh_agent_script_signs, \
        ssh_agent_script, \
        verify_signs = self.get_ssh_agent_script(username=login_user)
        # Get SSH agent instance.
        ssh_agent = SSHAgent(username=login_user,
                    script=ssh_agent_script,
                    script_uuid=ssh_agent_script_uuid,
                    script_path=ssh_agent_script_path,
                    script_opts=ssh_agent_script_opts,
                    script_signs=ssh_agent_script_signs)
        return ssh_agent, verify_signs

    def get_ssh_agent_script(self, username):
        """ Get users SSH agent script. """
        from otpme.lib.offline_token import OfflineToken
        # Get login status.
        login_status = self.get_login_status()

        if login_status:
            # Try to get SSH agent script from server.
            try:
                ssh_agent_script_path, \
                ssh_agent_script_opts, \
                ssh_agent_script_uuid, \
                ssh_agent_script_signs, \
                ssh_agent_script = self.get_user_ssh_script(username=username)
            except Exception as e:
                msg = _("Error getting user SSH agent script: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e
            # Like PAM: online the signatures are checked if agent
            # script signers are configured.
            verify_signs = "auto"

        elif login_status == None:
            # Try to get SSH agent script from offline tokens.
            try:
                offline_token = OfflineToken()
                offline_token.set_user(user=username)
                offline_token.lock()
                ssh_agent_script_path, \
                ssh_agent_script_opts, \
                ssh_agent_script_uuid, \
                ssh_agent_script_signs, \
                ssh_agent_script = offline_token.get_script(script_id="ssh-agent")
                offline_token.unlock()
            except Exception as e:
                msg = _("Error loading SSH script from offline tokens: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e
            # Like PAM: offline the signatures are not checked.
            verify_signs = False
        else:
            raise OTPmeException(_("Unable to get SSH agent script."))

        return (ssh_agent_script_path,
                ssh_agent_script_opts,
                ssh_agent_script_uuid,
                ssh_agent_script_signs,
                ssh_agent_script,
                verify_signs)

    def get_ssh_agent_env(self, ssh_agent):
        """ Agent variables as shell lines for eval. """
        import shlex
        agent_vars = {
                    'SSH_AUTH_SOCK'     : ssh_agent.ssh_auth_sock,
                    'SSH_AGENT_PID'     : ssh_agent.ssh_agent_pid,
                    'SSH_AGENT_NAME'    : ssh_agent.ssh_agent_name,
                    'GPG_AGENT_INFO'    : ssh_agent.gpg_agent_info,
                    }
        lines = []
        for var_name, var_value in agent_vars.items():
            if not var_value:
                continue
            var_value = shlex.quote(var_value)
            lines.append(f"{var_name}={var_value}; export {var_name};")
        if not lines:
            # e.g. "SSH agent already running." Not to stdout, an
            # eval would run it.
            if ssh_agent.script_output:
                error_message(ssh_agent.script_output.rstrip("\n"))
            return ""
        return "\n".join(lines)

    def start_ssh_agent(self):
        """ Start SSH agent via agent script. """
        #init_otpme()
        self.init()
        ssh_agent, verify_signs = self.get_ssh_agent()
        ssh_agent.start(verify_signs=verify_signs)
        return self.get_ssh_agent_env(ssh_agent)

    def stop_ssh_agent(self):
        """ Stop SSH agent via agent script. """
        #init_otpme()
        self.init()
        ssh_agent, verify_signs = self.get_ssh_agent()
        ssh_agent.stop(verify_signs=verify_signs)

    def restart_ssh_agent(self):
        """ Restart SSH agent via agent script. """
        #init_otpme()
        self.init()
        ssh_agent, verify_signs = self.get_ssh_agent()
        ssh_agent.stop(verify_signs=verify_signs)
        ssh_agent.start(verify_signs=verify_signs)
        return self.get_ssh_agent_env(ssh_agent)

    def ssh_agent_status(self):
        """ Get SSH agent status via agent script. """
        #init_otpme()
        self.init()
        ssh_agent, verify_signs = self.get_ssh_agent()
        if not ssh_agent.status(verify_signs=verify_signs):
            raise OTPmeException(_("Stopped"))
        return _("Running")

    def show_login_session(self, login_pid=None):
        """ Show login sessions. """
        from otpme.lib.humanize import units
        # Get login sessions from agent.
        login_sessions = self.get_login_sessions()

        if login_pid is not None:
            table_headers = [
                        "token",
                        "realm",
                        "site",
                        "login_time",
                        "reneg",
                        "next_reneg",
                        #"slp",
                        #"srp",
                        #"rsp",
                        "timeout",
                        "utimeout",
                        "offline",
                        "session_uuid",
                        ]
            table = PrettyTable(table_headers,
                                header_style="title",
                                vrules=NONE,
                                hrules=FRAME)

            table.align = "l"
            table.align["timeout"] = "c"
            table.align["utimeout"] = "c"
            table.padding_width = 0
            table.right_padding_width = 1

            try:
                login_token = login_sessions[login_pid]['login_token']
            except Exception:
                raise OTPmeException(f"Unknown session PID: {login_pid}") from None

            server_sessions = login_sessions[login_pid]['server_sessions']
            for realm in server_sessions:
                for site in server_sessions[realm]:
                    session = server_sessions[realm][site]
                    current_row = []
                    current_row.append(login_token)
                    current_row.append(realm)
                    current_row.append(site)

                    try:
                        login_time = session['login_time']
                        login_time = datetime.datetime.fromtimestamp(float(login_time))
                        login_time = login_time.strftime('%H:%M:%S %d.%m')
                    except Exception:
                        login_time = ""
                    current_row.append(login_time)

                    try:
                        last_reneg = session['last_reneg']
                    except Exception:
                        last_reneg = None

                    # Set last reneg time.
                    if last_reneg is None:
                        last_reneg = "Never"
                    else:
                        last_reneg = datetime.datetime.fromtimestamp(float(last_reneg))
                        last_reneg = last_reneg.strftime('%H:%M:%S %d.%m')

                    # Calculate next reneg stuff.
                    try:
                        next_retry = session['next_retry']
                    except Exception:
                        next_retry = None

                    try:
                        next_reneg = session['next_reneg']
                    except Exception:
                        next_reneg = None

                    try:
                        last_failed_reneg = session['last_failed_reneg']
                    except Exception:
                        last_failed_reneg = False

                    if next_retry is not None:
                        x_reneg = next_retry
                    elif next_reneg is not None:
                        x_reneg = next_reneg
                    else:
                        x_reneg = None

                    if x_reneg is not None:
                        x_reneg = datetime.datetime.fromtimestamp(float(x_reneg))
                        x_reneg = x_reneg.strftime('%H:%M:%S %d.%m')
                        if last_failed_reneg:
                            x_reneg = f"{x_reneg} (F)"
                    else:
                        x_reneg = ""

                    current_row.append(last_reneg)
                    current_row.append(x_reneg)

                    #try:
                    #    slp = session['slp']
                    #except:
                    #    slp = ""
                    #current_row.append(slp)

                    #try:
                    #    srp = session['srp']
                    #except:
                    #    srp = ""
                    #current_row.append(srp)

                    #try:
                    #    rsp = session['rsp']
                    #except:
                    #    rsp = ""
                    #current_row.append(rsp)

                    try:
                        timeout = session['session_timeout']
                        timeout = units.int2time(timeout, time_unit="s")[0]
                    except Exception:
                        timeout = ""
                    current_row.append(timeout)

                    try:
                        unused_timeout = session['session_unused_timeout']
                        unused_timeout = units.int2time(unused_timeout, time_unit="s")[0]
                    except Exception:
                        unused_timeout = ""
                    current_row.append(unused_timeout)

                    try:
                        offline = session['offline']
                        if offline == True:
                            offline = "Enabled"
                        else:
                            offline = "Disabled"
                    except Exception:
                        offline = ""
                    current_row.append(offline)

                    try:
                        session_uuid = session['session_uuid']
                    except Exception:
                        session_uuid = None
                    current_row.append(session_uuid)

                    table.add_row(current_row)

            output = table.get_string(border=True, fields=table_headers)
            # Remove top border.
            output = "\n".join(output.split("\n")[1:-1])

            return output

        table_headers = [
                    #"login_user",
                    #"id",
                    "PID",
                    #"user",
                    "token",
                    "pass_type",
                    "realm",
                    "site",
                    "type",
                    "acls",
                    "logins",
                    ]
        table = PrettyTable(table_headers,
                            header_style="title",
                            vrules=NONE,
                            hrules=FRAME)

        table.align = "l"
        #table.align["pid"] = "m"
        table.padding_width = 0
        table.right_padding_width = 1

        for login_pid in login_sessions:
            login_session = login_sessions[login_pid]

            # Skip empty sessions.
            try:
                login_token = login_session["login_token"]
            except Exception:
                continue

            current_row = []
            #current_row.append(login_session["session_id"])
            current_row.append(login_pid)
            #try:
            #    current_row.append(login_session["system_user"])
            #except:
            #    current_row.append("")
            try:
                current_row.append(login_session["login_token"])
            except Exception:
                current_row.append("")
            try:
                current_row.append(login_session["login_pass_type"])
            except Exception:
                current_row.append("")
            try:
                current_row.append(login_session["realm"])
            except Exception:
                current_row.append("")
            try:
                current_row.append(login_session["site"])
            except Exception:
                current_row.append("")
            try:
                # Set for each row: an unknown type took the one of the
                # row before.
                session_type = login_session.get("session_type") or ""
                if session_type == "realm_login":
                    session_type = "login"
                elif session_type == "ssh_key_pass":
                    session_type = "ssh_pass"
                current_row.append(session_type)
            except Exception:
                current_row.append("")
            try:
                acls = []
                for user in login_session["acls"]:
                    for acl in login_session["acls"][user]:
                        acls.append(f"{user}:{acl}")
                current_row.append("\n".join(acls))
            except Exception:
                current_row.append("")

            logins = []
            try:
                server_sessions = login_session["server_sessions"]
            except Exception:
                server_sessions = []
            for realm in server_sessions:
                for site in server_sessions[realm]:
                    logins.append(f"{realm}/{site}")
            current_row.append("\n".join(logins))

            table.add_row(current_row)

        output = table.get_string(border=True, fields=table_headers)
        # Remove top border.
        output = "\n".join(output.split("\n")[1:-1])

        return output

    def check_sites_sync(self, realm, site):
        """ Raise an exception if we must not sync the sites from the
        given site. The same rules as HostDaemon._sync_sites(). """
        from otpme.lib import maintenance
        own_site = realm == config.realm and site == config.site
        if not config.master_node:
            if own_site:
                return
            msg = _("The sites are synced from the own site.")
            raise OTPmeException(msg)
        # It writes realms, sites and CAs.
        if maintenance.is_active():
            msg = _("Site is in maintenance.")
            raise SiteMaintenance(msg)
        if own_site:
            msg = _("This is the master node of the site, it cannot sync with itself. Please give another one with --site.")
            raise OTPmeException(msg)
        if config.realm_master_node:
            return
        sync_site = backend.get_object(object_type="site",
                                        realm=realm,
                                        name=site)
        if not sync_site or sync_site.uuid != config.realm_master_uuid:
            msg = _("The master node syncs the sites from the master site.")
            raise OTPmeException(msg)

    def do_sync(self, sync_type="objects", resync=False, offline=False,
        sync_older_objects=False, ignore_changed_objects=False, sync_last_used=False,
        skip_object_deletion=False, max_tries=None,
        realm=None, site=None, sync_cache_on_failure=True, socket_uri=None,
        check_connected_site=True, remove_orphan_objects=False,
        request_site_cert=False, sites_object_types=None,
        need_cluster_status=True):
        """ Do a manual hostd sync. <request_site_cert>,
        <sites_object_types> and <need_cluster_status> are for the sync
        type sites, see OTPmeSyncP1.sync_sites(). """
        from otpme.lib import nsscache
        from otpme.lib import protocols
        from otpme.lib.sync_cache import SyncCache
        # Read at call time: a default argument would be bound on import,
        # before the config file is loaded.
        if max_tries is None:
            max_tries = config.hostd_sync_retry_count
        if config.host_data['type'] == "host":
            if sync_type == "token_counters" or sync_type == "used_otps":
                if not offline:
                    msg = "Hosts can only sync offline token data."
                    raise OTPmeException(msg)
        if realm is None:
            realm = config.realm
        if site is None:
            site = config.site
        if sync_type == "nsscache":
            try:
                nsscache_sync_status = nsscache.update(realm, site,
                                                    resync=resync,
                                                    cache_resync=resync,
                                                    lock=None)
            except Exception as e:
                nsscache_sync_status = False
                log_msg = _("Error updating nsscache: {e}", log=True)[1]
                log_msg = log_msg.format(e=e)
                self.logger.critical(log_msg)
                config.raise_exception()
            return nsscache_sync_status
        # We must run in non API mode when doing a sync.
        config.use_api = False
        conn_args = {}
        if sync_type == "sites":
            self.check_sites_sync(realm, site)
            # Nothing of the sites is in the sync cache on disk.
            sync_cache_on_failure = False
            if request_site_cert:
                conn_args['req_site_cert'] = True
        try:
            sync_conn = connections.get(daemon="syncd",
                                    realm=realm, site=site,
                                    socket_uri=socket_uri,
                                    timeout=None,
                                    **conn_args,
                                    interactive=False,
                                    check_connected_site=check_connected_site)
            sync_proto = sync_conn.protocol
        except Exception as e:
            sync_conn = None
            sync_cache = SyncCache(realm, site)
            sync_proto = sync_cache.protocol
            msg, log_msg = _("Unable to get sync connection: {realm}/{site}: {e}", log=True)
            msg = msg.format(realm=realm, site=site, e=e)
            log_msg = log_msg.format(realm=realm, site=site, e=e)
            self.logger.warning(log_msg)
            if not sync_cache_on_failure:
                return False
            if sync_proto:
                log_msg = _("Processing sync cache from disk.", log=True)[1]
                self.logger.info(log_msg)
            else:
                raise OTPmeException(msg) from e
        # Get protocol handler.
        proto_class = protocols.client.get_class(sync_proto)
        # Create protocol handler.
        proto_handler = proto_class(connection=sync_conn)
        # Under the lock of hostd, which syncs the sites as well.
        if sync_type == "sites":
            from otpme.lib import locking
            from otpme.lib.daemon.hostd import LOCK_TYPE
            sites_args = {
                        'request_site_cert'     : request_site_cert,
                        'need_cluster_status'   : need_cluster_status,
                        }
            if sites_object_types is not None:
                sites_args['sites_object_types'] = sites_object_types
            sync_lock = locking.acquire_lock(lock_type=LOCK_TYPE,
                                            lock_id="objects")
            try:
                return proto_handler.do_sync(sync_type=sync_type,
                                            realm=realm,
                                            site=site,
                                            **sites_args)
            finally:
                sync_lock.release_lock()
                sync_conn.close()
        # Start sync job.
        sync_status = proto_handler.do_sync(sync_type=sync_type,
                                    realm=realm,
                                    site=site,
                                    resync=resync,
                                    offline=offline,
                                    max_tries=max_tries,
                                    sync_last_used=sync_last_used,
                                    sync_older_objects=sync_older_objects,
                                    skip_object_deletion=skip_object_deletion,
                                    remove_orphan_objects=remove_orphan_objects,
                                    ignore_changed_objects=ignore_changed_objects)
        if sync_conn:
            sync_conn.close()
        # The sync puts the keys in the cache only. hostd writes the
        # authorized_keys files after it, under the same lock.
        if sync_type == "ssh_authorized_keys" and sync_status is not False:
            from otpme.lib import ssh
            from otpme.lib import locking
            from otpme.lib import filetools
            from otpme.lib.daemon.hostd import LOCK_TYPE
            sync_lock = locking.acquire_lock(lock_type=LOCK_TYPE,
                                    lock_id="sync_ssh_authorized_keys")
            try:
                sync_status = ssh.update_authorized_keys()
            finally:
                sync_lock.release_lock()
            filetools.touch(config.authorized_keys_dir)
        return sync_status

    def get_login_status(self):
        """ Get user login status. """
        try:
            self.whoami()
        except NotLoggedIn as e:
            return False
        return True

    def get_jwt(self, username, realm, site, challenge, reason="TESTING", access_group=None):
        """ Request JWT from authd. """
        register_module("otpme.lib.classes.realm")
        from otpme.lib import connections
        if access_group is None:
            # gen_jwt() expects <site>/<accessgroup>.
            access_group = f"{site}/{config.realm_access_group}"
        try:
            authd_conn = connections.get("authd",
                                        realm=realm,
                                        site=site,
                                        auto_auth=False,
                                        username=username,
                                        allow_untrusted=True,
                                        interactive=True)
        except Exception as e:
            msg = _("Unable to get connection to authd: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        try:
            authd_conn.authenticate(command="auth")
        except Exception as e:
            authd_conn.close()
            raise
        command_args = {}
        command_args['jwt_reason'] = reason
        command_args['jwt_challenge'] = challenge
        command_args['jwt_access_group'] = access_group
        try:
            status, \
            status_code, \
            response, \
            binary_data = authd_conn.send(command="get_jwt", command_args=command_args)
        except Exception as e:
            msg = f"Failed to get JWT: {e}"
            raise OTPmeException(msg) from e
        finally:
            authd_conn.close()
        if not status:
            msg = f"Failed to get JWT: {response}"
            raise OTPmeException(msg)
        return response

    def get_login_sessions(self):
        """ Get login sessions from agent. """
        from otpme.lib import json
        from otpme.lib import connections

        # Create otpme-agent instance
        from otpme.lib.classes.otpme_agent import OTPmeAgent
        otpme_agent = OTPmeAgent()

        username = None
        agent_conn = None

        # Check if otpme-agent is running
        agent_status, pid = otpme_agent.status(quiet=True)
        if not agent_status:
            msg = _("No running otpme-agent found...")
            raise OTPmeException(msg)

        # Try to get agent connection
        try:
            agent_conn = connections.get("agent")
        except Exception as e:
            msg = _("Error getting agent connection: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        # Try to get username for logged in user from otpme-agent
        username = agent_conn.get_user()

        if not username:
            raise OTPmeException(_("Not logged in."))

        # Get session list from agent
        json_string = agent_conn.get_sessions()

        session_list = json.decode(json_string, encoding="base64")

        return session_list

    def get_login_session_id(self):
        """ Get login sessions from agent. """
        from otpme.lib import connections

        # Create otpme-agent instance
        from otpme.lib.classes.otpme_agent import OTPmeAgent
        otpme_agent = OTPmeAgent()

        username = None
        agent_conn = None

        # Check if otpme-agent is running
        agent_status, pid = otpme_agent.status(quiet=True)
        if not agent_status:
            msg = _("No running otpme-agent found...")
            raise OTPmeException(msg)

        # Try to get agent connection
        try:
            agent_conn = connections.get("agent")
        except Exception as e:
            msg = _("Error getting agent connection: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        # Try to get username for logged in user from otpme-agent
        username = agent_conn.get_user()

        if not username:
            raise OTPmeException(_("Not logged in."))

        # Get session list from agent
        session_id = agent_conn.get_login_session_id()

        return session_id

    def get_tty(self):
        """ Get TTY from agent. """
        from otpme.lib import connections

        # Create otpme-agent instance
        from otpme.lib.classes.otpme_agent import OTPmeAgent
        otpme_agent = OTPmeAgent()

        agent_conn = None

        # Check if otpme-agent is running
        agent_status, pid = otpme_agent.status(quiet=True)
        if not agent_status:
            msg = _("No running otpme-agent found...")
            raise OTPmeException(msg)

        # Try to get agent connection
        try:
            agent_conn = connections.get("agent")
        except Exception as e:
            msg = _("Error getting agent connection: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        username = self.whoami()
        if not username:
            raise OTPmeException(_("Not logged in."))

        # Get TTY from agent
        tty = agent_conn.get_tty()

        return tty

    def get_display(self):
        """ Get DISPLAY from agent. """
        from otpme.lib import connections

        # Create otpme-agent instance
        from otpme.lib.classes.otpme_agent import OTPmeAgent
        otpme_agent = OTPmeAgent()

        agent_conn = None

        # Check if otpme-agent is running
        agent_status, pid = otpme_agent.status(quiet=True)
        if not agent_status:
            msg = _("No running otpme-agent found...")
            raise OTPmeException(msg)

        # Try to get agent connection
        try:
            agent_conn = connections.get("agent")
        except Exception as e:
            msg = _("Error getting agent connection: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        username = self.whoami()
        if not username:
            raise OTPmeException(_("Not logged in."))

        # Get DISPLAY from agent
        display = agent_conn.get_display()

        return display

    def get_sotp(self, command, subcommand):
        """ Get SOTP from agent. """
        from otpme.lib import connections

        # Create otpme-agent instance
        from otpme.lib.classes.otpme_agent import OTPmeAgent
        otpme_agent = OTPmeAgent()

        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception as e:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            help_text = self.get_help(msg)
            raise OTPmeException(help_text) from e

        # Parse command line.
        object_cmd, \
        object_required, \
        object_identifier, \
        command_args = cli.get_opts(command_syntax=command_syntax,
                                    command_line=self.command_line,
                                    command_args=self.command_args)

        agent_conn = None

        # Check if otpme-agent is running
        agent_status, pid = otpme_agent.status(quiet=True)
        if not agent_status:
            msg = _("No running otpme-agent found...")
            raise OTPmeException(msg)

        # Try to get agent connection
        try:
            agent_conn = connections.get("agent")
        except Exception as e:
            msg = _("Error getting agent connection: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        username = self.whoami()
        if not username:
            raise OTPmeException(_("Not logged in."))

        # Get SOTP from agent
        try:
            site = command_args['site']
        except KeyError:
            site = None
        try:
            sotp = agent_conn.get_sotp(site=site)[1]
        finally:
            agent_conn.close()

        return sotp

    def handle_private_key_command(self, command, subcommand):
        """ Get a private key of the user from otpme-agent, or put one there.

        What the key script uses. It asks for the unwrapped key first,
        and if the agent has none it asks for the wrapped one, unwraps
        it with the users key password and hands that back -- so the
        password is asked for once and not once per signature.

        Both kinds are the users own key and the agent only gives them
        to the login session they belong to, which is the same door the
        SSH key passphrase goes through.
        """
        from otpme.lib import connections
        from otpme.lib.offline_token import PRIVATE_KEY_ROLES

        # Create otpme-agent instance
        from otpme.lib.classes.otpme_agent import OTPmeAgent
        otpme_agent = OTPmeAgent()

        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception as e:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            help_text = self.get_help(msg)
            raise OTPmeException(help_text) from e

        # Parse command line. Caught like everywhere else: -h or an
        # option it does not know ended in a traceback.
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(command_syntax=command_syntax,
                                        command_line=self.command_line,
                                        command_args=self.command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            return self.get_help(str(e) or None)

        try:
            key_role = command_args['key_role']
        except KeyError:
            msg = _("Need --role.")
            raise OTPmeException(msg) from None
        # Here and not only in the agent, which answers a role it does
        # not know the same way it answers a key it does not have --
        # and a typo would then read as "no key".
        if key_role not in PRIVATE_KEY_ROLES:
            msg = _("Unknown key role: {key_role}")
            msg = msg.format(key_role=key_role)
            raise OTPmeException(msg)
        decrypted = command_args.get('decrypted', False)

        # Check if otpme-agent is running
        agent_status, pid = otpme_agent.status(quiet=True)
        if not agent_status:
            msg = _("No running otpme-agent found...")
            raise OTPmeException(msg)

        # Try to get agent connection
        try:
            agent_conn = connections.get("agent")
        except Exception as e:
            msg = _("Error getting agent connection: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        try:
            if subcommand == "add_private_key":
                # From stdin, because a private key on a command line
                # is a private key in the process list.
                private_key = sys.stdin.read().strip()
                if not private_key:
                    msg = _("Got empty private key.")
                    raise OTPmeException(msg)
                agent_conn.add_private_key(key_role=key_role,
                                        private_key=private_key,
                                        decrypted=decrypted)
                return ""
            if subcommand == "del_private_key":
                agent_conn.del_private_key(key_role=key_role)
                return ""
            private_key = agent_conn.get_private_key(key_role=key_role,
                                                    decrypted=decrypted)
        finally:
            agent_conn.close()

        if not private_key:
            msg = _("No private key.")
            raise OTPmeException(msg)

        return private_key

    def get_srp(self):
        """ Get SRP from agent. """
        from otpme.lib import connections

        # Create otpme-agent instance
        from otpme.lib.classes.otpme_agent import OTPmeAgent
        otpme_agent = OTPmeAgent()

        username = None
        agent_conn = None

        # Check if otpme-agent is running
        agent_status, pid = otpme_agent.status(quiet=True)
        if not agent_status:
            msg = _("No running otpme-agent found...")
            raise OTPmeException(msg)

        # Try to get agent connection
        try:
            agent_conn = connections.get("agent")
        except Exception as e:
            msg = _("Error getting agent connection: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        # Try to get username for logged in user from otpme-agent
        username = agent_conn.get_user()

        if not username:
            raise OTPmeException(_("Not logged in."))

        # Get SRP from agent
        srp = agent_conn.get_srp()[1]

        return srp

    def reneg(self, realm=None, site=None):
        """ Send renegotiation command to agent. """
        from otpme.lib import connections

        # Create otpme-agent instance.
        from otpme.lib.classes.otpme_agent import OTPmeAgent
        otpme_agent = OTPmeAgent()

        username = None
        agent_conn = None

        # Check if otpme-agent is running.
        agent_status, pid = otpme_agent.status(quiet=True)
        if not agent_status:
            msg = _("No running otpme-agent found...")
            raise OTPmeException(msg)

        # Try to get agent connection.
        try:
            agent_conn = connections.get("agent")
        except Exception as e:
            msg = _("Error getting agent connection: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        # Try to get username for logged in user from otpme-agent.
        username = agent_conn.get_user()

        if not username:
            raise OTPmeException(_("Not logged in."))

        # Send reneg command to agent.
        try:
            result = agent_conn.reneg_session(realm=realm, site=site)
            if config.verbose_level > 0:
                return result
        except Exception as e:
            raise OTPmeException(str(e)) from e

    def regen_master_key(self):
        """ Write the master key file again, from the master password and
        the salt kept here. """
        # Root first: a user was told about the salt file instead.
        if config.system_user() != "root":
            raise OTPmeException(_("You must be root for this command."))
        #init_otpme()
        self.init()
        if not os.path.exists(config.master_pass_salt_file):
            msg = _("Realm config does not have a master pass salt.")
            raise OTPmeException(msg)

        try:
            fd = open(config.master_pass_salt_file, "r")
            master_pass_salt = fd.read()
            fd.close()
        except Exception as e:
            msg = _("Error reading master pass salt from file: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        # Re-gen master key. A key file that is there has to be what the
        # password gives, see gen_master_key().
        config.gen_master_key(master_pass_salt=master_pass_salt,
                            must_match=True)

    def renew_auth_key(self):
        """ Regenerate host auth key. """
        config.daemon_mode = True
        #init_otpme()
        self.init()
        config.daemon_mode = False
        from otpme.lib import host
        from otpme.lib import backend

        if config.system_user() != "root":
            raise OTPmeException(_("You must be root for this command."))

        if config.master_node:
            config.use_api = True

        for x in ['node', 'host']:
            myhost = backend.get_object(object_type=x, uuid=config.uuid)
            if myhost:
                break
        host_private_key = myhost.gen_auth_key()

        command_args = {}
        command_args['public_key'] = myhost.public_key
        try:
            self.send_command(command=myhost.type,
                            subcommand="public_key",
                            command_line=[myhost.name],
                            command_args=command_args)
        except Exception as e:
            msg = _("Failed to send auth key to server: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        # Save public key of host object.
        lock_caller = "renew_auth_key"
        myhost.acquire_lock(lock_caller=lock_caller)
        myhost._write()
        myhost.release_lock(lock_caller=lock_caller)
        # Update private auth key file.
        host.update_data(host_auth_key=host_private_key)

        # We need to reload daemon and agent after renewing key.
        self.handle_command(command="controld", command_line=["reload"])
        self.handle_command(command="agent", command_line=["reload"])

    def renew_host_cert(self):
        """ Get a new certificate for the key this host has. """
        config.daemon_mode = True
        #init_otpme()
        self.init()
        config.daemon_mode = False
        from otpme.lib import host
        from otpme.lib import backend
        from otpme.lib.pki import utils

        if config.system_user() != "root":
            raise OTPmeException(_("You must be root for this command."))

        for x in ['node', 'host']:
            myhost = backend.get_object(object_type=x, uuid=config.uuid)
            if myhost:
                break

        # Get host key.
        host_key = config.host_data['key']

        # Generate CSR.
        _my_site = backend.get_object(object_type="site", uuid=config.site_uuid)
        _my_site_ca = backend.get_object(object_type="ca", uuid=_my_site.ca)
        host_cert_req, host_key = utils.create_csr(myhost.fqdn,
                                                country=_my_site_ca.country,
                                                state=_my_site_ca.state,
                                                locality=_my_site_ca.locality,
                                                organization=_my_site_ca.organization,
                                                ou=_my_site_ca.ou,
                                                email=_my_site_ca.email,
                                                key=host_key)
        command_args = {}
        command_args['cert_req'] = host_cert_req
        try:
            self.send_command(command=myhost.type,
                            subcommand="renew_cert",
                            command_line=[myhost.name],
                            command_args=command_args)
        except Exception as e:
            msg = _("Failed to send renew cert command to server: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        command_args = {}
        try:
            host_cert = self.send_command(command=myhost.type,
                                        subcommand="dump_cert",
                                        command_line=[myhost.name],
                                        command_args=command_args,
                                        client_type="RAPI")
        except Exception as e:
            msg = _("Failed to send dump cert command to server: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        # A renewal by hostd that was under way is overtaken by this one:
        # the node revoked its certificate. Kept, it would be taken in
        # place of ours (host_cert_renew.pick_pair()).
        from otpme.lib import host_cert_renew
        renew_paths = host_cert_renew.get_paths()
        for x_file in (renew_paths['new_cert'], renew_paths['new_key']):
            if os.path.exists(x_file):
                os.remove(x_file)

        # Update host cert in files. The key with it: where a renewal
        # with a new key was under way, it is that key the request was
        # made with, and key.pem still has the old one.
        host.update_data(host_cert=host_cert, host_key=host_key)

        # We need to reload daemon and agent after renewing key.
        self.handle_command(command="controld", command_line=["reload"])
        self.handle_command(command="agent", command_line=["reload"])

    def dump_object(self, object_id):
        """ Dump object config. """
        #init_otpme()
        self.init()
        # Send command.
        command = "tool"
        subcommand = "dump_object"
        command_args = {'object_id':object_id}
        response = self.send_command(daemon="mgmtd",
                                command=command,
                                subcommand=subcommand,
                                command_args=command_args)
        return response

    def delete_object(self, object_id):
        """ Delete an object as it is stored, see mgmt1._cmd_delete_object. """
        #init_otpme()
        self.init()
        register_module("otpme.lib.multiprocessing")
        mgmt_client = self.get_mgmt_client()
        command = "delete_object"
        command_args = {'object_id':object_id}
        status, \
        response = mgmt_client.send(command=command,
                                command_args=command_args,
                                client_type="CLIENT")
        if status == False:
            raise OTPmeException(response)

    def force_sync(self, object_id):
        """ Write an object whole so a peer gets it again. """
        self.init()
        command = "tool"
        subcommand = "force_sync"
        command_args = {'object_id':object_id}
        response = self.send_command(daemon="mgmtd",
                                command=command,
                                subcommand=subcommand,
                                command_args=command_args)
        return response

    def dump_index(self, object_id):
        """ Dump object index. """
        #init_otpme()
        self.init()
        command = "tool"
        subcommand = "dump_index"
        command_args = {'object_id':object_id}
        response = self.send_command(daemon="mgmtd",
                                command=command,
                                subcommand=subcommand,
                                command_args=command_args)
        return response

    def import_object(self, object_config, object_id, password=None):
        """ Import object. """
        from otpme.lib import json
        self.init()
        # Encode object config.
        object_config = json.encode(object_config, encoding="base64")
        command_args = {}
        command_args['password'] = password
        command_args['object_id'] = object_id
        command_args['object_config'] = object_config

        mgmt_client = self.get_mgmt_client()
        command = "backend"
        command_args['subcommand'] = "import"
        status, \
        response = mgmt_client.send_command(command=command,
                                    command_args=command_args)
        if status is False:
            raise OTPmeException(response)
        return response

    def gen_motp(self, **kwargs):
        """ Generate MOTP. """
        from otpme.lib.otp.motp import motp
        otps = motp.generate(**kwargs)
        return otps

    def gen_refresh(self, username, password):
        """ Generate SRP. """
        from otpme.lib import srp
        password_hash  = otpme_pass.gen_one_iter_hash(username=username,
                                                password=password)
        return srp.gen(password_hash)

    def gen_logout(self, username, password):
        """ Generate SLP. """
        from otpme.lib import slp
        password_hash  = otpme_pass.gen_one_iter_hash(username=username,
                                                password=password)
        logout_pass = slp.gen(password_hash)
        return logout_pass

    def gen_mschap(self, username, password):
        """ Generate MSCHAP stuff. """
        from otpme.lib import mschap_util
        password_hash  = stuff.gen_nt_hash(password)

        nt_key, \
        challenge, \
        response = mschap_util.generate(username, password_hash)

        mschap_data = {
                    'nt_key'    : nt_key,
                    'challenge' : challenge,
                    'response'  : response,
                    }

        return mschap_data

    def gen_refresh_mschap(self, username, password):
        """ Generate MSCHAP SRP. """
        from otpme.lib import srp
        from otpme.lib import mschap_util
        password_hash  = stuff.gen_nt_hash(password)
        refresh_pass = srp.gen(password_hash)
        refresh_pass_hash = stuff.gen_nt_hash(refresh_pass)

        nt_key, \
        challenge, \
        response = mschap_util.generate(username, refresh_pass_hash)

        mschap_data = {
                    'nt_key'    : nt_key,
                    'challenge' : challenge,
                    'response'  : response,
                    }

        return mschap_data

    def gen_logout_mschap(self, username, password):
        """ Generate MSCHAP SLP. """
        from otpme.lib import slp
        from otpme.lib import mschap_util
        password_hash  = stuff.gen_nt_hash(password)

        logout_pass = slp.gen(password_hash)
        logout_pass_hash = stuff.gen_nt_hash(logout_pass)

        nt_key, \
        challenge, \
        response = mschap_util.generate(username, logout_pass_hash)

        mschap_data = {
                    'nt_key'    : nt_key,
                    'challenge' : challenge,
                    'response'  : response,
                    }

        return mschap_data

    def get_login_token(self):
        """ Get login token from otpme-agent. """
        from otpme.lib import connections
        # Try to get agent connection.
        try:
            agent_conn = connections.get("agent")
        except Exception as e:
            msg = _("Unable to get agent connection: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        # Try to get login token.
        try:
            login_token = agent_conn.get_login_token()
        except Exception as e:
            msg = _("Error getting login token from agent: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        return login_token

    def get_login_token_type(self):
        """ Get login token type from otpme-agent. """
        from otpme.lib import connections
        # Try to get agent connection.
        try:
            agent_conn = connections.get("agent")
        except Exception as e:
            msg = _("Unable to get agent connection: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        # Try to get login token type.
        try:
            login_token_type = agent_conn.get_login_token_type()
        except Exception as e:
            msg = _("Error getting login token type from agent: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        return login_token_type

    def get_login_pass_type(self):
        """ Get login token from otpme-agent. """
        from otpme.lib import connections
        # Try to get agent connection.
        try:
            agent_conn = connections.get("agent")
        except Exception as e:
            msg = _("Unable to get agent connection: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        # Try to get login token.
        try:
            login_pass_type = agent_conn.get_login_pass_type()
        except Exception as e:
            msg = _("Error getting login pass type from agent: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        return login_pass_type

    def start_sync(self, sync_type, resync=False, realm=None,
        site=None, request_site_cert=False):
        """ Tell daemon to start sync. """
        if resync:
            if sync_type == "nsscache":
                cmd = "resync_nsscache"
                sync_message = self.send_command(daemon="hostd",
                                                command=cmd,
                                                interactive=False)
            elif not sync_type or sync_type == "objects":
                # First start a sync of all sites.
                cmd = "sync_sites"
                sites_message = self.send_command(daemon="hostd",
                                                command=cmd,
                                                interactive=False)
                # Then start resync of all objects.
                cmd = "resync_objects"
                if site:
                    if not realm:
                        realm = config.realm
                command_args = {}
                if realm:
                    command_args['realm'] = realm
                if site:
                    command_args['site'] = site
                sync_message = self.send_command(daemon="hostd",
                                                command=cmd,
                                                command_args=command_args,
                                                interactive=False)
                sync_message = f"{sites_message}\n{sync_message}"
            else:
                return self.get_help()
        else:
            if sync_type == "sites":
                cmd = "sync_sites"
                command_args = {'request_site_cert':request_site_cert}
                sync_message = self.send_command(daemon="hostd",
                                                command=cmd,
                                                command_args=command_args,
                                                interactive=False)
            elif sync_type == "objects":
                cmd = "sync_objects"
                if site:
                    if not realm:
                        realm = config.realm
                command_args = {}
                if realm:
                    command_args['realm'] = realm
                if site:
                    command_args['site'] = site
                sync_message = self.send_command(daemon="hostd",
                                                command=cmd,
                                                command_args=command_args,
                                                interactive=False)
            elif sync_type == "token_data":
                cmd = "sync_token_data"
                sync_message = self.send_command(daemon="hostd",
                                                command=cmd,
                                                interactive=False)
            elif sync_type == "ssh_authorized_keys":
                cmd = "sync_ssh_authorized_keys"
                sync_message = self.send_command(daemon="hostd",
                                                command=cmd,
                                                interactive=False)
            elif sync_type == "nsscache":
                cmd = "sync_nsscache"
                sync_message = self.send_command(daemon="hostd",
                                                command=cmd,
                                                interactive=False)
            elif sync_type is None:
                sync_message = []
                cmd = "sync_objects"
                result = self.send_command(daemon="hostd",
                                            command=cmd,
                                            interactive=False)
                sync_message.append(result)
                cmd = "sync_token_data"
                result = self.send_command(daemon="hostd",
                                            command=cmd,
                                            interactive=False)
                sync_message.append(result)
                cmd = "sync_ssh_authorized_keys"
                result = self.send_command(daemon="hostd",
                                            command=cmd,
                                            interactive=False)
                sync_message.append(result)
                sync_message = "\n".join(sync_message)
            else:
                return self.get_help()
        return sync_message

    def get_sync_status(self):
        """ Get sync status from hostd. """
        from otpme.lib import json
        cmd = "get_sync_status"
        response = self.send_command(daemon="hostd", command=cmd)
        sync_status = json.decode(response)
        return sync_status

    def daemon_dump(self, dump_type):
        """ Dump daemon caches. """
        try:
            object_id = self.command_line[1]
        except Exception:
            object_id = None

        if dump_type == "acl_cache":
            command_args = {}
            cmd = "dump_acl_cache"
            if object_id:
                command_args['parameter'] = object_id
            dump_result = self.send_command(daemon="hostd", command=cmd,
                                            command_args=command_args)
        elif dump_type == "sync_map":
            cmd = "dump_sync_map"
            dump_result = self.send_command(daemon="hostd", command=cmd)
        else:
            return self.get_help()

        return dump_result

    def add_signer(self, signer_type, object_oid,
        private=False, pin=True, tags=None,
        verify_token_opts=True, allow_throwaway_key=False,
        **kwargs):
        """ Add signer.

        <allow_throwaway_key> is only for remote_access signers: it says
        this one may ask for a shell on a key the job brings along. See
        OTPmeSigner and confd/job.py check_throwaway_key().
        """
        from otpme.lib.classes.signing import OTPmeSigner
        from otpme.lib.classes.signing import resolve_tags
        #init_otpme()
        self.init()

        # FIXME: docu!!!
        # - signatures without key pinning only protect against some attack vectors/configration issues
        # 	- e.g. if a attacker gets access to a role (e.g. by a wrong ACL) he should not have access to. any node that
        # 		requires a valid signature from your siging key is safe, even if the role would allow
        # 		the attacker to access the node. But if the attacker gets access to your user object he can change your
        # 		signing keys which get synced to each host/node and create a new valid signature.
        # - key pinning involves some manual action on each host/node
        # 	- this is a design decision!!!!!
        # 		- only a user with root access should be able to change the valid signers of a host/node!??
        # 			- only token and agent/key script signer are an exception because the are user specific
        # 			- but if the root user defines a global key script signer(s) this has precedence
        #	- possible --tag variants
        #		--tag oid
        #		--tag type:name (e.g. user:aaron.donaldson)
        #		--tag sometag
        #		--tag sometag=withvalue
        #
        if signer_type not in OTPmeSigner.supported_signer_types:
            msg = _("Invalid signer type: {signer_type}")
            msg = msg.format(signer_type=signer_type)
            raise OTPmeException(msg)

        if allow_throwaway_key and signer_type != "remote_access":
            # It says what may be asked for in a remote_access job and
            # nothing else, so a signer of another type carrying it
            # would read as a permission that is not there.
            msg = _("Only a remote_access signer takes --allow-throwaway-key.")
            raise OTPmeException(msg)

        # FIXME: do we want to allow this command to run as user?
        #       - allow non-root user to configure global singers?
        #       - send command to hostd that executes commands?
        if signer_type not in config.valid_private_signer_types:
            if config.system_user() != "root":
                msg = _("You need to be root to add signers of type: {signer_type}")
                msg = msg.format(signer_type=signer_type)
                raise OTPmeException(msg)
            if private:
                msg = _("signer type only allowed as global signer: {signer_type}")
                msg = msg.format(signer_type=signer_type)
                raise OTPmeException(msg)

        # Resolve tags.
        resolved_tags = []
        if tags:
            resolved_tags = resolve_tags(tags=tags, from_uuid=False)

        # Get signer UUID. OTPmeOid() says a bad OID with an
        # OTPmeException, not with InvalidOID: the message below was
        # never seen.
        try:
            object_oid = oid.get(object_oid)
        except OTPmeException as err:
            msg = _("Invalid signer OID (e.g. 'user|realm/name' or 'role|realm/site/name'): {object_oid}")
            msg = msg.format(object_oid=object_oid)
            raise OTPmeException(msg) from err
        object_uuid = stuff.resolve_oid(object_oid)

        # Create signer object.
        signer = OTPmeSigner(object_uuid=object_uuid,
                            signer_type=signer_type,
                            pinned=pin,
                            tags=resolved_tags,
                            verify_token_opts=verify_token_opts,
                            allow_throwaway_key=allow_throwaway_key)
        signer.load()
        # A role whose members have no sign key gives no key at all:
        # the signer would be there and nothing would check out.
        if not signer.signers:
            msg = _("No sign key found for any member of: {object_oid}")
            msg = msg.format(object_oid=object_oid)
            raise OTPmeException(msg)

        # Save signer to file.
        self.save_signer(signer=signer,
                        private=private)

    def save_signer(self, signer, private, replace=False):
        """ Save signer to signers directory.

        <replace> writes over the file of the same signer, which is what
        enable, disable and update do. They deleted it and wrote it
        again, and a write that failed in between left no signer at all.
        create_file() replaces a file whole.
        """
        from otpme.lib import filetools
        signers = self.get_signers(private=private)
        for x in signers:
            if replace and x.uuid == signer.uuid:
                continue
            if signer == x:
                msg = _("Signer already exists: {uuid}: {object_oid}")
                msg = msg.format(uuid=x.uuid, object_oid=x.object_oid)
                raise OTPmeException(msg)

        # The signers of the host are what it trusts: root's, and
        # readable for everyone, as they hold public keys only. They
        # belonged to otpme and could be written by its group, so any
        # process of that user could change what the host trusts.
        file_owner = "root"
        signers_dir = config.signers_dir
        if private:
            file_owner=config.system_user()
            signers_dir = config.user_signers_dir

        signers_dir = os.path.join(signers_dir, signer.signer_type)
        if not os.path.exists(signers_dir):
            try:
                filetools.create_dir(signers_dir,
                                    user=file_owner,
                                    mode=0o755)
            except Exception as e:
                msg = _("Failed to create signers dir: {signers_dir}: {e}")
                msg = msg.format(signers_dir=signers_dir, e=e)
                raise OTPmeException(msg) from e

        file_content = signer.dumps()
        signers_file = os.path.join(signers_dir, signer.uuid)
        try:
            filetools.create_file(path=signers_file,
                                content=file_content,
                                user=file_owner,
                                mode=0o644)
        except Exception as e:
            msg = _("Failed to write signers file: {signers_file}: {e}")
            msg = msg.format(signers_file=signers_file, e=e)
            raise OTPmeException(msg) from e

    def del_signer(self, signer_uuid, username=None, private=False, **kwargs):
        """ Delete signer. """
        from otpme.lib import filetools
        signers_dir = config.signers_dir
        if private:
            signers_dir = config.user_signers_dir
            if username:
                signers_dir = config.get_user_signers_dir(username)

        signer = self.get_signers(signer_uuid=signer_uuid,
                                    username=username,
                                    private=private)
        if not signer:
            msg = _("Signer does not exist.")
            raise OTPmeException(msg)

        signers_dir = os.path.join(signers_dir, signer.signer_type)
        signers_file = os.path.join(signers_dir, signer.uuid)
        if not os.path.exists(signers_file):
            msg = _("Signer file does not exist: {signer_uuid}: {signers_file}")
            msg = msg.format(signer_uuid=signer_uuid, signers_file=signers_file)
            raise OTPmeException(msg)

        try:
            filetools.delete(signers_file)
        except Exception as e:
            msg = _("Failed to delete signers file: {signers_file}: {e}")
            msg = msg.format(signers_file=signers_file, e=e)
            raise OTPmeException(msg) from e

    def update_signer(self, signer_uuid=None, private=False,
        signer_type=None, remove_gone=False, verify_token_opts=None,
        allow_throwaway_key=None, **kwargs):
        """ Update signer. One by its UUID, or all of a signer type.

        A user who left must not take their signatures with them. What
        they signed is out there -- the key script of an offline token,
        an agent script -- and still has to validate, so an update keeps
        the signer and every key it pinned, whether the user was deleted
        or only taken out of the role.

        With <remove_gone> it does not: a signer whose user or role was
        deleted is refused, and a role drops the members it does not
        have anymore. That is how their keys are taken out once nothing
        needs them.

        <verify_token_opts> and <allow_throwaway_key> are what a signer
        may ask for. None leaves them as they are, which is what an
        update that is only about the keys wants: they are set when a
        signer is added, and this is the only way to change one of them
        without taking the signer away and putting it back.
        """
        signers = self.get_signers_to_change(signer_uuid=signer_uuid,
                                            signer_type=signer_type,
                                            private=private)

        if allow_throwaway_key:
            not_remote_access = [x for x in signers
                                if x.signer_type != "remote_access"]
            if not_remote_access:
                msg = _("Only a remote_access signer takes --allow-throwaway-key.")
                raise OTPmeException(msg)

        # One signer that cannot be loaded (with <remove_gone>: its user
        # was deleted) stopped the loop, and the ones after it were not
        # updated, without a word about them.
        failed = []
        for signer in signers:
            try:
                signer.load(keep_gone=not remove_gone)
            except Exception as e:
                failed.append(f"{signer.uuid}: {signer.object_oid}: {e}")
                continue
            if verify_token_opts is not None:
                signer.verify_token_opts = verify_token_opts
            if allow_throwaway_key is not None:
                signer.allow_throwaway_key = allow_throwaway_key
            self.save_signer(signer=signer, private=private, replace=True)
        if failed:
            msg = _("Signers not updated:\n{failed}")
            msg = msg.format(failed="\n".join(failed))
            raise OTPmeException(msg)

    def get_signers_to_change(self, signer_uuid=None, signer_type=None,
        private=False):
        """ One signer by its UUID, or all of a type: what update,
        enable and disable work on. """
        if not signer_uuid and not signer_type:
            msg = _("Need <signer_uuid> or <signer_type>.")
            raise OTPmeException(msg)

        result = self.get_signers(signer_uuid=signer_uuid,
                                    signer_type=signer_type,
                                    private=private)
        if not result:
            if signer_uuid:
                msg = _("Unknown signer: {signer_uuid}")
                msg = msg.format(signer_uuid=signer_uuid)
                raise OTPmeException(msg)
            msg = _("No signers of type found: {signer_type}")
            msg = msg.format(signer_type=signer_type)
            raise OTPmeException(msg)

        if signer_uuid:
            return [result]
        return result

    def enable_signer(self, signer_uuid=None, private=False,
        signer_type=None, **kwargs):
        """ Enable signer. """
        signers = self.get_signers_to_change(signer_uuid=signer_uuid,
                                            signer_type=signer_type,
                                            private=private)
        for signer in signers:
            signer.enable()
            self.save_signer(signer=signer, private=private, replace=True)

    def disable_signer(self, signer_uuid=None, private=False,
        signer_type=None, **kwargs):
        """ Disable signer. """
        signers = self.get_signers_to_change(signer_uuid=signer_uuid,
                                            signer_type=signer_type,
                                            private=private)
        for signer in signers:
            signer.disable()
            self.save_signer(signer=signer, private=private, replace=True)

    def get_signers(self, signer_type=None, signer_uuid=None,
        private=False, username=None, pinned=None):
        """ Load signers from files. """
        from otpme.lib.classes.signing import OTPmeSigner

        if private and signer_type:
            if signer_type not in config.valid_private_signer_types:
                msg = _("Invalid private signer type: {signer_type}")
                msg = msg.format(signer_type=signer_type)
                raise OTPmeException(msg)

        signers_dir = config.signers_dir
        if private:
            signers_dir = config.user_signers_dir
            if username:
                signers_dir = config.get_user_signers_dir(username)

        signers = []
        signer_dirs = glob.glob(f"{signers_dir}/*")
        for x in signer_dirs:
            x_signer_type = x.split("/")[-1]
            type_dir = os.path.join(signers_dir, x_signer_type)

            signers_files = glob.glob(f"{type_dir}/*")
            for signers_file in signers_files:
                x_uuid = signers_file.split("/")[-1]
                if signer_uuid and x_uuid != signer_uuid:
                    continue
                if signer_type  and x_signer_type != signer_type:
                    continue
                try:
                    fd = open(signers_file, "r")
                    file_content = fd.read()
                    fd.close()
                except Exception as e:
                    msg = _("Failed to read signers file: {signers_file}: {e}")
                    msg = msg.format(signers_file=signers_file, e=e)
                    raise OTPmeException(msg) from e

                x_signer = OTPmeSigner()
                x_signer.loads(file_content)

                if pinned is not None:
                    if x_signer.pinned != pinned:
                        continue
                signers.append(x_signer)
        if signer_uuid:
            if signers:
                return signers[0]
            return None
        signers = sorted(signers)
        return signers

    def show_signer(self, signer_uuid=None, private=False,
        signer_type=None, **kwargs):
        """ Show signers. One by its UUID, all of a type, or all. """
        from termcolor import colored
        from otpme.lib.classes.signing import resolve_tags
        #init_otpme()
        self.init()
        table_headers = [
                    "uuid (*pinned)",
                    "status",
                    "type",
                    "verify opts",
                    "throwaway key",
                    "user/role",
                    "signers",
                    #"realm",
                    #"site",
                    #"pinned",
                    "tags",
                    ]
        #type_header = "type"
        #if private:
        #    type_header = f"{type_header} (private)"
        #table_headers.insert(2, type_header)
        table = PrettyTable(table_headers,
                            header_style="title",
                            vrules=NONE,
                            hrules=FRAME)

        table.align = "l"
        #table.align["timeout"] = "c"
        table.padding_width = 0
        table.right_padding_width = 1

        signers = self.get_signers(signer_uuid=signer_uuid,
                                    signer_type=signer_type,
                                    private=private)
        if signer_uuid:
            # One UUID answers with one signer, not with a list of them.
            if not signers:
                msg = _("Unknown signer: {signer_uuid}")
                msg = msg.format(signer_uuid=signer_uuid)
                raise OTPmeException(msg)
            signers = [signers]
        for x_signer in signers:
            current_row = []

            uuid_str = x_signer.uuid
            if x_signer.pinned:
                uuid_str = f"{uuid_str}*"
            current_row.append(uuid_str)

            signer_status = "Disabled"
            if x_signer.enabled:
                signer_status = "Enabled"
            current_row.append(signer_status)

            current_row.append(x_signer.signer_type)

            # Token options the SSH key is used with must be included in
            # the signature.
            verify_token_opts = "no"
            if x_signer.verify_token_opts:
                verify_token_opts = "yes"
            current_row.append(verify_token_opts)

            # Whether this signer may ask for a shell on a key the job
            # brings along. Shown because it is the one thing about a
            # signer that nobody can see from the outside, and it is a
            # permission that only root on this host can hand out.
            allow_throwaway_key = "no"
            if x_signer.allow_throwaway_key:
                allow_throwaway_key = "yes"
            current_row.append(allow_throwaway_key)

            # Get user/signer OID. A deleted user still has a signer, so
            # the OID cached in it is what names them: the UUID alone
            # says nothing about who it was.
            signer_uuid = x_signer.object_uuid
            try:
                signer_oid = stuff.resolve_uuid(signer_uuid)
            except Exception:
                signer_oid = None

            signer_status = x_signer.check_outdated()
            if not signer_oid:
                signer_oid = x_signer.object_oid
                signer_status = "deleted"

            signer_info = str(signer_oid)
            if signer_status == "deleted":
                # There is no object to look the UUID up in anymore, so
                # the cached OID is what says who this was.
                signer_info = f"{signer_info} ({signer_uuid}) (deleted)"
                signer_info = colored(signer_info, "red")
            elif signer_status:
                signer_info = f"{signer_info} ({signer_status})"
                signer_info = colored_orange(signer_info)
            current_row.append(signer_info)

            # Check if signer keys are outdated.
            signers = []
            for x in x_signer.signers:
                object_oid = x_signer.signers[x]['oid']
                key_status = x_signer.check_outdated(uuid=x)
                if not key_status:
                    signers.append(object_oid)
                    continue
                signer_info = f"{object_oid} ({key_status})"
                if key_status == "deleted":
                    signer_info = colored(signer_info, "red")
                else:
                    signer_info = colored_orange(signer_info)
                signers.append(signer_info)
            signers = "\n".join(signers)
            current_row.append(signers)

            #current_row.append(x_signer.realm)
            #current_row.append(x_signer.site)

            #current_row.append(x_signer.pinned)

            tags = resolve_tags(x_signer.tags)
            tags = "\n".join(tags)
            current_row.append(tags)

            table.add_row(current_row)

        output = table.get_string(border=True, fields=table_headers)
        # Remove top border.
        output = "\n".join(output.split("\n")[1:-1])

        # Add info on private signers.
        if private:
            system_user = config.system_user()
            msg = _("{output}\n\n***Private signers of user '{system_user}'***")
            output = msg.format(output=output, system_user=system_user)

        return output

    def join_realm(self, host_type, realm=None, site=None,
        domain=None, host_name=None, socket_uri=None, jotp=None, unit=None,
        host_key_len=None,
        ca_key_len=None, site_key_len=None, ca_valid=None, site_valid=None,
        trust_site_cert=False, no_daemon_start=False,
        check_site_cert=None, fingerprint_digest=None, create_db_indexes=False):
        """ Join host/node to realm. """
        from otpme.lib.join import JoinHandler
        # Disable interactive policies (e.g. reauth).
        disabled_interactive_policies = False
        if "interactive" not in config.ignore_policy_tags:
            disabled_interactive_policies = True
            config.ignore_policy_tags.append("interactive")

        if realm is None:
            realm = config.connect_realm
        if site is None:
            site = config.connect_site

        # Try to join realm.
        join_handler = JoinHandler()
        try:
            result = join_handler.join_realm(domain=domain,
                                            realm=realm,
                                            site=site,
                                            socket_uri=socket_uri,
                                            host_type=host_type,
                                            host_name=host_name,
                                            host_key_len=host_key_len,
                                            ca_key_len=ca_key_len,
                                            site_key_len=site_key_len,
                                            ca_valid=ca_valid,
                                            site_valid=site_valid,
                                            jotp=jotp,
                                            unit=unit,
                                            force=config.force,
                                            no_daemon_start=no_daemon_start,
                                            trust_site_cert=trust_site_cert,
                                            check_site_cert=check_site_cert,
                                            create_db_indexes=create_db_indexes,
                                            fingerprint_digest=fingerprint_digest)
        finally:
            if disabled_interactive_policies:
                if "interactive" in config.ignore_policy_tags:
                    config.ignore_policy_tags.remove("interactive")
        return result

    def leave_realm(self, domain=None, lotp=None, offline=None,
        keep_host=None, keep_data=False, keep_cache=False, keep_cert=False):
        """ Leave realm. """
        from otpme.lib.join import JoinHandler
        # Disable interactive policies (e.g. reauth).
        disabled_interactive_policies = False
        if "interactive" not in config.ignore_policy_tags:
            disabled_interactive_policies = True
            config.ignore_policy_tags.append("interactive")

        host_type = None
        if not offline:
            self.init()
            if not config.uuid:
                msg = "Host is not a realm member."
                raise OTPmeException(msg)
            host_type = config.host_data['type']

        if host_type == "node":
            if keep_host is None:
                keep_host = False
        if host_type == "host":
            if keep_host is None:
                keep_host = True

        # Try to leave realm.
        join_handler = JoinHandler()
        try:
            result = join_handler.leave_realm(domain=domain,
                                        host_type=host_type,
                                        offline=offline,
                                        keep_host=keep_host,
                                        keep_data=keep_data,
                                        keep_cache=keep_cache,
                                        keep_cert=keep_cert,
                                        lotp=lotp)
        finally:
            if disabled_interactive_policies:
                if "interactive" in config.ignore_policy_tags:
                    config.ignore_policy_tags.remove("interactive")
        return result

    def login(self, username=None, password=None, node=None,
        authorize_host=True, start_otpme_agent=True, **kwargs):
        """ Do realm login. """
        from otpme.lib.classes.login_handler import LoginHandler
        self.init(use_backend=False)
        if start_otpme_agent:
            try:
                stuff.start_otpme_agent(user=config.system_user(),
                                        wait_for_socket=False,
                                        quiet=False)
            except Exception as e:
                config.raise_exception()
                msg = _("Unable to start otpme-agent: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e
        if password is None:
            if config.stdin_pass:
                password = config.stdin_pass
        login_use_dns = config.login_use_dns
        if node:
            login_use_dns = False
        try:
            login_session_id = os.environ['OTPME_LOGIN_SESSION']
        except KeyError:
            login_session_id = None
        login_handler = LoginHandler()
        try:
            login_handler.login(username=username,
                                password=password,
                                node=node,
                                interactive=True,
                                authorize_host=authorize_host,
                                #cache_login_tokens=True,
                                start_otpme_agent=False,
                                login_session_id=login_session_id,
                                login_use_dns=login_use_dns,
                                use_ssh_agent=config.use_ssh_agent,
                                use_smartcard=config.use_smartcard,
                                **kwargs)
        except Exception as e:
            raise OTPmeException(str(e)) from e
        # login_benchmark --logout takes the session from here.
        self.login_response = login_handler.login_response
        login_message = login_handler.login_response['login_message']
        return login_message

    def logout(self):
        """ Do realm logout. """
        from otpme.lib.classes.login_handler import LoginHandler
        #init_otpme(use_backend=False)
        self.init(use_backend=False)
        login_handler = LoginHandler()
        try:
            result = login_handler.logout()
        except Exception as e:
            raise OTPmeException(str(e)) from e
        return result

    def whoami(self):
        """ Get login status. """
        from otpme.lib.classes.login_handler import LoginHandler
        #init_otpme(use_backend=False)
        self.init(use_backend=False)
        login_handler = LoginHandler()
        return login_handler.whoami()

    def handle_message_command(self, command, command_line):
        """ Show a message box to users that are logged in.

        Who may send is not decided here but by idled, from the
        certificate of this host: a node may, and a host may where the
        site put it into allow_user_messages. So this says what it
        wants and reports what came back, the way "who" does.
        """
        from otpme.lib import cli
        from otpme.lib import help
        from otpme.lib import idle
        help_dict = help.get_cmd_help(command)
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(
                                command_syntax=help_dict['message']['cmd'],
                                command_line=list(command_line))
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            return self.get_help(str(e))
        self.init()
        text = command_args.get('text')
        username = command_args.get('username')
        host = command_args.get('host')
        all_users = bool(command_args.get('all_users'))
        asked_for = [x for x in (username, host, all_users) if x]
        if len(asked_for) != 1:
            msg = _("Give one of --user, --host or --all.")
            raise OTPmeException(msg)
        told = idle.message(text=text,
                            title=command_args.get('title'),
                            username=username,
                            host=host,
                            all_users=all_users)
        if not told:
            return _("Nobody to tell: no matching user is logged in.")
        msg = _("Message sent to {count} user(s).")
        return msg.format(count=told)

    def who(self, username=None):
        """ Get online users. """
        self.init()
        try:
            # Preauth, see idle.notify_host().
            idled_conn = connections.get("idled",
                                         auto_auth=False,
                                         auto_preauth=True,
                                         handle_host_auth=False,
                                         handle_user_auth=False,
                                         encrypt_session=False)
            command_args = {'username':username}
            status, \
            status_code, \
            response, \
            binary_data = idled_conn.send(command="who", command_args=command_args)
        except Exception as e:
            msg = _("Failed to connect to idled: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg)

        table = PrettyTable(["user",
                            "login token",
                            "host",
                            "ip",
                            "connect time",
                            "login time",
                            "session",
                            'version'],
                            header_style="title",
                            vrules=NONE,
                            hrules=HEADER)
        table.align = "l"
        table.padding_width = 0
        table.right_padding_width = 1

        # A refusal of idled is an error and not the answer: returned,
        # it was printed like a list and the command ended well.
        if not status:
            raise OTPmeException(response)

        if not response:
            return table.get_string()

        for user in sorted(response):
            for host in sorted(response[user]):
                entry = response[user][host] or {}
                host = entry.get("host", "-")
                ip = entry.get("client_ip", "-")
                login_token = entry.get("login_token")
                login_time = entry.get("login_time")
                session = entry.get("session")
                version = entry.get("version")
                if login_time is None:
                    login_time_str = "-"
                else:
                    login_time_str = datetime.datetime.fromtimestamp(
                        login_time).strftime("%Y-%m-%d %H:%M:%S")
                connect_time = entry.get("connect_time")
                if connect_time is None:
                    connect_time_str = "-"
                else:
                    connect_time_str = datetime.datetime.fromtimestamp(
                        connect_time).strftime("%Y-%m-%d %H:%M:%S")
                table.add_row([user,
                            login_token,
                            host,
                            ip,
                            connect_time_str,
                            login_time_str,
                            session,
                            version])

        return table.get_string()

    def host_who(self, host=None):
        """ The hosts waiting to be told that there is a job for them.

        The same question "who" asks, about hosts instead of users. A
        host that is here learns of a new job right away; one that is
        not picks it up on its next round, so this says who is quick
        and who is not.
        """
        self.init()
        try:
            # Preauth, see idle.notify_host().
            idled_conn = connections.get("idled",
                                        auto_auth=False,
                                        auto_preauth=True,
                                        handle_host_auth=False,
                                        handle_user_auth=False,
                                        encrypt_session=False)
            command_args = {'host':host}
            status, \
            status_code, \
            response, \
            binary_data = idled_conn.send(command="host_who",
                                        command_args=command_args)
        except Exception as e:
            msg = _("Failed to connect to idled: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg)

        table = PrettyTable(["host",
                            "type",
                            "ip",
                            "connect time",
                            "version"],
                            header_style="title",
                            vrules=NONE,
                            hrules=HEADER)
        table.align = "l"
        table.padding_width = 0
        table.right_padding_width = 1

        # See who().
        if not status:
            raise OTPmeException(response)
        if not response:
            return table.get_string()

        # Sorted by name and not by uuid: the uuid is the key the
        # dispatcher needs, the name is the thing anybody reads.
        entries = sorted(response.values(),
                        key=lambda x: str(x.get("host", "")))
        for entry in entries:
            connect_time = entry.get("connect_time")
            if connect_time is None:
                connect_time_str = "-"
            else:
                connect_time_str = datetime.datetime.fromtimestamp(
                    connect_time).strftime("%Y-%m-%d %H:%M:%S")
            table.add_row([entry.get("host", "-"),
                        entry.get("type", "-"),
                        entry.get("client_ip", "-"),
                        connect_time_str,
                        entry.get("version") or "-"])

        return table.get_string()

    def get_ssh_key_pass(self):
        """ Get SSH key passphrase from running otpme-agent. """
        from otpme.lib import connections
        from otpme.lib.classes.otpme_agent import OTPmeAgent
        ssh_key_pass = None
        # Create otpme-agent instance
        system_user = config.system_user()
        otpme_agent = OTPmeAgent(user=system_user)

        # Check if otpme-agent is running
        agent_status, pid = otpme_agent.status(quiet=True)
        if not agent_status:
            return

        # Try to get agent connection
        try:
            agent_conn = connections.get("agent", user=system_user)
        except Exception as e:
            return

        ssh_key_pass = agent_conn.get_ssh_key_pass()[1]

        return ssh_key_pass

    def start_pinentry(self, title="pinentry-otpme", wrap_pinentry=None,
        pinentry_bin=None, pinentry_opts=None):
        """ Start GPG pinentry wrapper. """
        #from otpme.lib.pinentry import pinentry
        from otpme.lib.pinentry.wrapper import pinentry_wrapper

        # Check if we have to wrap an existing pinentry.
        if pinentry_bin is None:
            pinentry_bin = config.pinentry
            if pinentry_bin == "otpme-pinentry":
                if wrap_pinentry is None:
                    wrap_pinentry = False
            else:
                if wrap_pinentry is None:
                    wrap_pinentry = True

        # Get login session ID.
        try:
            login_session_id = os.environ['OTPME_LOGIN_SESSION']
        except Exception:
            login_session_id = None

        # Make sure we do not auth to agent with users login session.
        try:
            del (os.environ['OTPME_LOGIN_SESSION'])
        except Exception:
            pass

        # FIXME: the autoconfirm_file should be in session_dir but for this we would
        #        need to create a login session id in pam_otpme because there is no
        #        login session when we need the autoconfirmation.
        # Check if we have to autoconfirm key usage. This file is created by
        # pam_otpme while the user is logging in and thus otpme-pinentry cannot
        # ask for confirmation of key usage.
        username = config.system_user()
        autoconfirm_file = config.get_pinentry_autoconfirm_file(username)

        # Try to get users DISPLAY from file
        if login_session_id:
            env_dir = config.get_user_env_dir()
            session_dir = f"{env_dir}/{login_session_id}"
            display_file = f"{session_dir}/.display"
            if os.path.exists(display_file):
                fd = open(display_file, "r")
                display = fd.readline()
                fd.close()
                if display.startswith(":"):
                    os.environ['DISPLAY'] = display

        # Set path to users Xauthority file
        user_home = os.path.expanduser("~")
        os.environ['XAUTHORITY'] = f"{user_home}/.Xauthority"

        if wrap_pinentry:
            # Get original pinentry opts
            if pinentry_opts is None:
                pinentry_opts = self.command_line
        # Start pinentry/wrapper.
        #pinentry.run(title=title,
        #            pinentry_bin=pinentry_bin,
        #            pinentry_opts=pinentry_opts,
        #            wrapper=wrap_pinentry,
        #            debug_file=debug_file,
        #            autoconfirm_file=autoconfirm_file,
        #            pin_function=self.get_ssh_key_pass)

        pinentry_wrapper(pin=None,
                     pin_function=self.get_ssh_key_pass,
                     autoconfirm_file=autoconfirm_file,
                     fallback=True,
                     #debug_file="/tmp/pinentry.log",
                     pinentry_bin=pinentry_bin)

    def get_authorized_keys(self, username):
        """ Get authorized keys for the given user.

        The reading of them lives in otpme/lib/ssh.py, because this is
        not the only thing on a host that lets an SSH key in: a remote
        access session asks the same question (confd/base.py
        run_remote_access), and one host has to have one answer.
        """
        from otpme.lib import ssh
        return ssh.get_authorized_keys(username)

    def handle_token_add_del_command(self, command, subcommand):
        """ Handle token add/del command. """
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception as e:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            help_text = self.get_help(msg)
            raise OTPmeException(help_text) from e

        # Parse command line.
        object_cmd, \
        object_required, \
        object_identifier, \
        command_args = cli.get_opts(command_syntax=command_syntax,
                                    command_line=self.command_line,
                                    command_args=self.command_args)

        command = "user"
        if subcommand == "add":
            subcommand = "add_token"
        else:
            subcommand = "del_token"

        token_path = object_identifier
        try:
            token_user = token_path.split("/")[0]
            token_name = token_path.split("/")[1]
        except Exception:
            help_text = self.get_help()
            raise OTPmeException(help_text)

        object_list = [token_user]
        command_args['token_name'] = token_name

        result = self.send_command(daemon="mgmtd",
                                command="user",
                                subcommand=subcommand,
                                command_args=command_args,
                                object_list=object_list,
                                parse_command_syntax=False,
                                interactive=True)
        return result

    def handle_dictionary_word_learning_command(self, command, subcommand):
        """ Handle dictionary word learning command. """
        from otpme.lib.spsc import SPSC
        from otpme.lib.spsc import split_password
        from itertools import permutations
        # Show help if needed
        if len(self.command_line) < 2:
            return self.get_help()

        # Get command syntax
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line
        local_command_args = {}
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            local_command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=self.command_line,
                                            command_args=local_command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))

        alphabet = 'abcdefghijklmnopqrstuvwxyz'
        all_combinations = []
        for subset in permutations(alphabet, 3):
            comb = "".join(subset)
            all_combinations.append(comb)

        # Get path to dictionary file.
        dict_file = local_command_args['dict_file']

        if not os.path.exists(dict_file):
            msg = _("No such file or directory: {dict_file}")
            msg = msg.format(dict_file=dict_file)
            raise OTPmeException(msg)

        title = f"Reading: {os.path.basename(dict_file)} "

        try:
            file_size = get_uncompressed_size(dict_file)
        except UnsupportedCompressionType:
            file_size = os.path.getsize(dict_file)

        pbar = stuff.get_progressbar(maxval=file_size, title=title)

        spsc = SPSC()
        spsc.import_from_file(filename=dict_file,
                                dict_name=object_identifier,
                                dict_type="guessing",
                                min_word_len=4,
                                progressbar=pbar)
        all_dict = {}
        counter = 0
        dictionary = spsc.dictionaries[object_identifier]['dict']
        dict_size = len(dictionary)
        title = f"Processing matches: {object_identifier} "
        pbar = stuff.get_progressbar(maxval=dict_size, title=title)
        for word in dictionary:
            counter += 1
            pbar.update(counter)
            all_slices = []
            start = f"{word[0:3]}:"
            end = f":{word[-3:]}"
            all_slices.append(start)
            middle = word[3:-3]
            if len(middle) > 2:
                middle_slices = split_password(middle, slice_len=3)
                for s in middle_slices:
                    middle_slice = f":{middle_slices[s]['slice']}:"
                    all_slices.append(middle_slice)
            all_slices.append(end)
            for x in all_slices:
                if not x in all_dict:
                    comb = x.replace(":", "")
                    all_dict[x] = 0
                all_dict[x] += 1
        pbar.finish()

        title = f"Processing non-matches: {object_identifier} "
        dict_size = len(all_dict)
        pbar = stuff.get_progressbar(maxval=dict_size, title=title)

        counter = 0
        sorted_dict = {}
        for x in all_dict:
            counter += 1
            pbar.update(counter)
            number = int(all_dict[x])
            try:
                comb = str(x.replace(":", ""))
                all_combinations.remove(comb)
            except Exception:
                pass

            if number < 3:
                continue
            if not number in sorted_dict:
                sorted_dict[number] = []
            if not x in sorted_dict[number]:
                sorted_dict[number].append(x)
        pbar.finish()

        word_list = []
        for x in sorted(sorted_dict, reverse=True):
            for word in sorted_dict[x]:
                word_list.append(word)

        for x in all_combinations:
            comb = f"-{x}-"
            word_list.append(comb)

        self.subcommand = "word_import"
        self.command_line = [ object_identifier ]
        # Pieces for a dictionary of type guessing, see add_words().
        self.command_args = { 'word_list' : word_list, 'guessing' : True }

    def handle_pass_command(self, command, subcommand, client_type="CLIENT"):
        """ Handle the commands that name an entry of a password.

        The entry name, username, URL, notes and the password itself
        never go to mgmtd. They are kept here for the PASS_CRYPT
        callback, which does the work on this side (see
        otpme.lib.pass_crypt), and the command goes out without them.
        """
        from otpme.lib import pass_crypt
        # Get command syntax.
        # A wrong command line ends with the help, the way send_command()
        # ends it.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception as e:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            raise OTPmeException(self.get_help(msg)) from e
        # Parse command line.
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(command_syntax=command_syntax,
                                        command_line=self.command_line,
                                        command_args={})
        except Exception as e:
            if str(e) == "help":
                raise OTPmeException(self.get_help()) from e
            raise OTPmeException(self.get_help(str(e))) from e
        if not object_identifier:
            msg = _("Error: Please give {command}")
            msg = msg.format(command=command)
            raise OTPmeException(self.get_help(msg))
        local_args, remote_args = pass_crypt.split_local_args(command_args)
        if command == "pass" and subcommand == "add":
            # Whether to ask for an entry, not the entry.
            remote_args['with_entry'] = bool(local_args.get('entry_name'))
        pass_crypt.set_local_request(local_args)
        login_user = config.login_user
        return self.send_command(daemon="mgmtd",
                                command=command,
                                subcommand=subcommand,
                                command_args=remote_args,
                                object_list=object_identifier,
                                parse_command_syntax=False,
                                username=login_user,
                                client_type=client_type)

    def handle_pass_offline(self, subcommand, command_line, error=None):
        """ Answer otpme-pass from what this host keeps of the passwords.

        When no node could be reached at all (<error>), or when asked
        to with --offline (no <error>), and only for what reads (see
        otpme.lib.pass_cache). Opened with the key script, as online.
        <command_line> as given, from before anything parsed it.
        """
        from otpme.lib import stuff
        from otpme.lib import pass_cache
        if subcommand not in pass_cache.OFFLINE_SUBCOMMANDS:
            if error:
                raise error
            msg = _("--offline works only with: {subcommands}")
            msg = msg.format(subcommands=", ".join(pass_cache.OFFLINE_SUBCOMMANDS))
            raise OTPmeException(msg)
        # The passwords are opened where the user sits, see
        # OTPmeClient.pass_crypt().
        register_module("otpme.lib.host")
        if config.host_data['type'] != "host":
            if error:
                raise error
            msg = _("Passwords are kept for offline use only on hosts.")
            raise OTPmeException(msg)
        try:
            command_syntax = self.get_command_syntax("pass", subcommand)
        except Exception as e:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            raise OTPmeException(self.get_help(msg)) from e
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(command_syntax=command_syntax,
                                        command_line=list(command_line),
                                        command_args={})
        except Exception as e:
            if str(e) == "help":
                raise OTPmeException(self.get_help()) from e
            raise OTPmeException(self.get_help(str(e))) from e
        username = config.login_user
        try:
            cache = pass_cache.read_cache(username)
        except OTPmeException as e:
            if not error:
                raise
            msg = _("No node reachable: {error}")
            msg = msg.format(error=error)
            raise OTPmeException(f"{msg}\n{e}") from error
        key_mode = cache['key_mode']
        def unwrap_key(encrypted_key):
            if not self.interactive:
                msg = _("Cannot call key script in non-interactive mode.")
                raise OTPmeException(msg)
            # What otpme-agent shows when it asks to confirm.
            fernet_key = stuff.pkey_decrypt(username,
                                            encrypted_key,
                                            key_mode,
                                            reason=f"otpme-pass {subcommand} --offline",
                                            encode=False)
            if not fernet_key:
                msg = _("Key script returned an empty key.")
                raise OTPmeException(msg)
            return fernet_key
        return pass_cache.handle_offline(subcommand, cache, unwrap_key,
                                        object_name=object_identifier,
                                        command_args=command_args)

    def handle_dictionary_word_import_command(self, command, subcommand):
        """ Handle dictionary word import command. """
        from otpme.lib.spsc import SPSC
        # Show help if needed.
        if len(self.command_line) < 2:
            return self.get_help()

        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        local_command_args = {}
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            local_command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=self.command_line,
                                            command_args=local_command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))

        # Get path to dictionary file.
        dict_file = local_command_args['dict_file']

        if not os.path.exists(dict_file):
            msg = _("No such file or directory: {dict_file}")
            msg = msg.format(dict_file=dict_file)
            raise OTPmeException(msg)

        title = f"Processing file: {os.path.basename(dict_file)} "

        try:
            file_size = get_uncompressed_size(dict_file)
        except UnsupportedCompressionType:
            file_size = os.path.getsize(dict_file)

        pbar = stuff.get_progressbar(maxval=file_size, title=title)

        spsc = SPSC()
        spsc.import_from_file(filename=dict_file,
                                dict_name=object_identifier,
                                dict_type="list",
                                min_word_len=3,
                                progressbar=pbar)

        word_list = spsc.dump(object_identifier)
        self.command_line = [ object_identifier ]
        # Whole words, not for a dictionary of type guessing, see
        # add_words().
        self.command_args = { 'word_list' : word_list, 'guessing' : False }

    def handle_script_add_command(self, command, subcommand):
        """ Handle script add command. """
        register_module("otpme.lib.multiprocessing")
        # Init otpme.
        #init_otpme()
        self.init()

        # Show help if needed.
        if len(self.command_line) < 1:
            return self.get_help()

        if "--stdin-pass" in self.command_line:
            if config.read_stdin_pass:
                msg = _("--stdin-pass option conflicts with global option.")
                raise OTPmeException(msg)
            # Get password from stdin if given.
            try:
                # When a user is configured for key_mode=server the private
                # key might be encrypted with a passphrase (AES).
                self.user_aes_pass = stuff.read_pass_from_stdin()
            except Exception:
                pass

        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        object_cmd, \
        object_required, \
        object_identifier, \
        command_args = cli.get_opts(command_syntax=command_syntax,
                                    command_line=self.command_line,
                                    command_args=self.command_args)

        script_path = command_args['script']

        # Read file content.
        fd = open(script_path, "r")
        file_content = fd.read()
        fd.close()

        script_base64 = encode(file_content, "base64")

        # Build final command to OTPme script.
        command_line = [ object_identifier, script_base64 ]

        # Add script.
        try:
            self.send_command(command="script",
                            subcommand="add",
                            command_line=command_line)
        except Exception as e:
            msg = f"Error adding script: {e}\n"
            raise OTPmeException(msg) from e

    def handle_user_gen_csr_command(self, command, subcommand):
        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        local_command_args = {}
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            local_command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=self.command_line,
                                            command_args=local_command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))

        # Get stdin pass option.
        try:
            stdin_pass = local_command_args['stdin_pass']
        except Exception:
            stdin_pass = False

        # Check if we got "--stdin-pass" (and not the global one)
        if stdin_pass:
            if config.read_stdin_pass:
                msg = _("--stdin-pass option conflicts with global option.")
                raise OTPmeException(msg)
            # Get key passphrase from stdin.
            self.user_key_pass = sys.stdin.readline().replace("\n", "")

        from otpme.lib.pki.utils import SUBJECT_ATTRIBUTE_ORDER
        from otpme.lib.pki.utils import build_openssl_subject
        from otpme.lib.pki.utils import build_rfc4514_subject
        from otpme.lib.pki.utils import build_openssl_extensions

        def split_list(value):
            """ A comma separated option as a list. """
            if not value:
                return None
            items = [x.strip() for x in value.split(",")]
            return [x for x in items if x] or None

        # Init otpme.
        #init_otpme()
        self.init()

        # The subject of the request. The common name is the user unless
        # another one was given: a request has to say who it is for, and
        # this one is for a user.
        common_name = local_command_args.get('common_name')
        if not common_name:
            common_name = object_identifier
        subject_attributes = {}
        for x_name in SUBJECT_ATTRIBUTE_ORDER:
            x_value = local_command_args.get(x_name)
            if not x_value:
                continue
            subject_attributes[x_name] = x_value
        # Both forms of it, because the key script hands the request to
        # openssl or to the card and the two take different ones, see
        # pki/utils.py.
        openssl_subject = build_openssl_subject(common_name,
                                                **subject_attributes)
        rfc4514_subject = build_rfc4514_subject(common_name,
                                                **subject_attributes)
        # What a request has to ask for to be of use for S/MIME: the
        # address in the subject alternative name, and the two usages.
        # The subject carries the address as well (--email), but on its
        # own that is the old way and a CA following current practice
        # wants it here.
        san_email = split_list(local_command_args.get('san_email'))
        key_usage = split_list(local_command_args.get('key_usage'))
        ext_key_usage = split_list(local_command_args.get('ext_key_usage'))
        try:
            openssl_extensions = build_openssl_extensions(
                                            san_email=san_email,
                                            key_usage=key_usage,
                                            ext_key_usage=ext_key_usage)
        except OTPmeException as e:
            raise OTPmeException(str(e)) from None

        script_command = [ "gen_csr" ]
        # The arguments of the command go last, the way they do for
        # "sign": run_key_script() puts script_command first, the
        # options of the key script after it, and these at the end. An
        # argument in between throws the option parsing of the script
        # off, because it shifts over the positional list while it walks
        # the options.
        #
        # Named, because all of them but the subject are optional and
        # leaving one out must not move the next one.
        script_options = [
                    "--openssl-subject", openssl_subject,
                    "--rfc4514-subject", rfc4514_subject,
                    ]
        # The PIV slot, for a user whose key is on a card. Left out
        # means the slot the key script was configured with -- and it
        # has to be left out rather than passed empty, because the
        # script stops collecting its arguments at the first empty one.
        for x_name, x_value in (('slot', local_command_args.get('slot')),
                                ('san-email', ",".join(san_email or [])),
                                ('key-usage', ",".join(key_usage or [])),
                                ('ext-key-usage',
                                    ",".join(ext_key_usage or []))):
            if not x_value:
                continue
            script_options += [ f"--{x_name}", x_value ]
        # And the same extensions the way openssl takes them, for a key
        # that is not on a card.
        for x_extension in openssl_extensions:
            script_options += [ "--openssl-ext", x_extension ]

        # Run key script to generate a CSR with users private key.
        script_status, \
        script_stdout, \
        script_stderr, \
        script_pid = stuff.run_key_script(username=object_identifier,
                                        script_command=script_command,
                                        script_options=script_options,
                                        key_pass=self.user_key_pass,
                                        call=False)

        # Make sure script output is string.
        if isinstance(script_stdout, bytes):
            script_stdout = script_stdout.decode()
        if isinstance(script_stderr, bytes):
            script_stderr = script_stderr.decode()

        if script_status != 0:
            self.newline = False
            if script_stderr == "":
                output = script_stdout
            else:
                output = script_stderr
            msg = _("Error running key script: {output}")
            msg = msg.format(output=output)
            raise OTPmeException(msg)
        if not script_stdout:
            msg = _("Key script returned no CSR.")
            raise OTPmeException(msg)

        # The request is handed to whoever asked for it. Signing it, and
        # keeping the certificate that comes back, is not part of this
        # command -- which is why it is called gen_csr.
        self.newline = False
        return script_stdout

    def get_edit_file(self, name):
        """ The file to edit in: ~/.otpme/edit/<md5 of name>.tmp.

        The same name gives the same file, so vim finds the last cursor
        position again. The file was in /tmp, where any user can make it
        first, as a file of their own or as a symlink, and create_file()
        follows a symlink (realpath). They could read what was edited and
        change it before it was saved, and with root editing a symlink
        let them write over any file. In a directory that only we can
        write to, nobody else can make the file first.
        """
        conf_dir = config.get_user_conf_dir(config.system_user())
        edit_dir = os.path.join(conf_dir, "edit")
        os.makedirs(edit_dir, mode=0o700, exist_ok=True)
        # makedirs() takes a directory that is there as it is.
        dir_stat = os.lstat(edit_dir)
        if not stat.S_ISDIR(dir_stat.st_mode) \
        or dir_stat.st_uid != os.geteuid():
            msg = _("Not a directory of our own: {path}")
            msg = msg.format(path=edit_dir)
            raise OTPmeException(msg)
        os.chmod(edit_dir, 0o700)
        return os.path.join(edit_dir, f"{stuff.gen_md5(name)}.tmp")

    def handle_script_edit_command(self, command, subcommand):
        """ Handle script edit command. """
        register_module("otpme.lib.multiprocessing")
        from otpme.lib import filetools
        from subprocess import call
        # Init otpme.
        #init_otpme()
        self.init()

        # Get login user.
        login_user = config.login_user
        if not login_user:
            login_user = config.system_user()

        # Show help if needed.
        if len(self.command_line) < 1:
            return self.get_help()

        # Try to get users preferred editor.
        try:
            editor = os.environ['EDITOR']
        except Exception:
            editor = "vim"

        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception as e:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            help_text = self.get_help(msg)
            raise OTPmeException(help_text) from e

        # Parse command line.
        try:
            object_cmd, \
            object_required, \
            object_list, \
            command_args = cli.get_opts(command_syntax=command_syntax,
                                        command_line=self.command_line,
                                        command_args=self.command_args)
        except Exception as e:
            config.raise_exception()
            if str(e) == "help":
                help_text = self.get_help()
                raise OTPmeException(help_text) from e
            elif str(e) != "":
                help_text = self.get_help(str(e))
                raise OTPmeException(help_text) from e
        script_path = object_list
        # Get script.
        script_content = self.send_command(command="script",
                                        subcommand="dump",
                                        username=login_user,
                                        object_list=[script_path],
                                        parse_command_syntax=False,
                                        client_type="RAPI")

        tmp_file = self.get_edit_file(script_path)
        # Generate script md5sum before editing.
        old_script_sum = stuff.gen_md5(script_content)
        # Write script to temp file.
        filetools.create_file(path=tmp_file,
                            content=script_content,
                            user=config.system_user(),
                            mode=0o700)
        # Start editor.
        call([editor, tmp_file])
        # Read file content.
        fd = open(tmp_file, "r")
        file_content = fd.read()
        fd.close()
        # Generate md5sum from edited script.
        new_script_sum = stuff.gen_md5(file_content)
        # Check if file has changed.
        if new_script_sum == old_script_sum:
            os.remove(tmp_file)
            msg = _("Nothing changed.")
            return msg

        script_base64 = encode(file_content, "base64")

        # Build final command to replace OTPme script with new one.
        command_line = [ '-r', script_path, script_base64 ]

        try:
            self.command_args['sign'] = command_args['sign']
        except KeyError:
            pass
        # Add edited script.
        try:
            self.send_command(command="script",
                            subcommand="add",
                            command_line=command_line,
                            username=login_user)
        except Exception as e:
            msg = f"Error updating script: {e}\n"
            msg = f"{msg}Script saved to temporary file: {tmp_file}"
            raise OTPmeException(msg) from e

        # Remove temp file
        os.remove(tmp_file)

        # Nothing more to do for edit command
        return ""

    def handle_info_edit_command(self, command, subcommand, command_line):
        """ Handle object info edit command. """
        register_module("otpme.lib.multiprocessing")
        from otpme.lib import filetools
        from subprocess import call
        # Init otpme.
        #init_otpme()
        self.init()

        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(command_syntax=command_syntax,
                                        command_line=command_line,
                                        command_args=self.command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))

        # Without an object get_opts() hands out an empty list, which
        # was sent on as the name of one. Asked as send_command() asks.
        if object_cmd and object_required and not object_identifier:
            if not self.get_default_object:
                msg = _("Error: Please give {command}")
                msg = msg.format(command=command)
                return self.get_help(msg)
            object_identifier = self.get_default_object()
        if isinstance(object_identifier, list):
            object_identifier = object_identifier[0]

        if "info" in command_args:
            result = self.send_command(command=command,
                                            subcommand="info",
                                            command_args=command_args,
                                            object_list=[object_identifier],
                                            parse_command_syntax=False,
                                            client_type="RAPI")
            return result

        # Try to get users preferred editor.
        try:
            editor = os.environ['EDITOR']
        except Exception:
            editor = "vim"

        # Get object info.
        info_content = self.send_command(command=command,
                                        subcommand="dump_info",
                                        command_args=command_args,
                                        object_list=[object_identifier],
                                        parse_command_syntax=False,
                                        client_type="RAPI")

        tmp_file = self.get_edit_file(command)
        # Generate info md5sum before editing.
        old_info_sum = stuff.gen_md5(info_content)
        # Write info to temp file.
        filetools.create_file(path=tmp_file,
                            content=info_content,
                            user=config.system_user(),
                            mode=0o700)
        # Start editor.
        call([editor, tmp_file])
        # Read file content.
        fd = open(tmp_file, "r")
        file_content = fd.read()
        fd.close()
        # Generate md5sum from edited info.
        new_info_sum = stuff.gen_md5(file_content)
        # Check if file has changed.
        if new_info_sum == old_info_sum:
            os.remove(tmp_file)
            msg = _("Nothing changed.")
            return msg

        # Build final command to replace OTPme info with new one.
        command_args['info'] = file_content

        # Add edited info.
        try:
            self.send_command(command=command,
                            subcommand="info",
                            command_args=command_args,
                            parse_command_syntax=False,
                            object_list=[object_identifier])
        except Exception as e:
            msg = f"Error updating info: {e}\n"
            msg = f"{msg}Info saved to temporary file: {tmp_file}"
            raise OTPmeException(msg) from e

        # Remove temp file
        os.remove(tmp_file)

        # Nothing more to do for edit command
        return ""

    def handle_user_key_pass_command(self, command, subcommand):
        """ Handle user key pass command. """
        # Init otpme.
        self.init()
        # Will hold current and new passwords.
        password = None
        new_password = None
        # Get login user.
        login_user = config.login_user
        if not login_user:
            login_user = config.system_user()

        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        local_command_args = {}
        command_line = list(self.command_line)
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            local_command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=command_line,
                                            command_args=local_command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))

        if login_user != object_identifier:
            msg = _("Please login as user: {user}")
            msg = msg.format(user=object_identifier)
            raise OTPmeException(msg)

        # Get key mode of users private key (server or client).
        try:
            key_mode = self.get_user_key_mode(login_user)
        except Exception as e:
            msg = _("Error getting key mode: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        # Check if we got "--stdin-pass" (and not the global one).
        if "--stdin-pass" in self.command_line:
            if config.read_stdin_pass:
                msg = _("--stdin-pass option conflicts with global option.")
                raise OTPmeException(msg)
            stdin = sys.stdin.readline().replace("\n", "")
            try:
                password = stdin.split("\0")[0]
                new_password = stdin.split("\0")[1]
            except Exception:
                msg =(_("Input format for --stdin-pass is: old_pass\x00new_pass"))
                raise OTPmeException(msg) from None

            if key_mode == "server":
                # Add current and new password to command args.
                self.command_args['password'] = password
                self.command_args['new_password'] = new_password

        if key_mode == "client":
            # Get user site.
            hostd_conn = connections.get("hostd")
            user_site = hostd_conn.get_user_site(login_user)

            script_command = [ "change_key_pass" ]
            script_options = []

            # Run key script.
            script_status, \
            script_stdout, \
            script_stderr, \
            script_pid = stuff.run_key_script(username=login_user,
                                            key_pass=password, call=False,
                                            key_pass_new=new_password,
                                            script_command=script_command,
                                            script_options=script_options)

            # Make sure script output is string.
            if isinstance(script_stdout, bytes):
                script_stdout = script_stdout.decode()
            if isinstance(script_stderr, bytes):
                script_stderr = script_stderr.decode()

            if script_status != 0:
                self.newline = False
                if script_stderr == "":
                    msg = _("Error running key script: {script_stdout}")
                    msg = msg.format(script_stdout=script_stdout)
                    raise OTPmeException(msg)
                else:
                    msg = _("Error running key script: {script_stderr}")
                    msg = msg.format(script_stderr=script_stderr)
                    raise OTPmeException(msg)

            if not script_stdout:
                msg = _("Got no private key from key script.")
                raise OTPmeException(msg)

            # Get keys from stdout.
            user_sign_priv_key, user_encrypt_priv_key = script_stdout.split("\0")

            try:
                self.set_user_key(username=login_user,
                                key=user_sign_priv_key,
                                key_role="sign",
                                private=True,
                                force=True,
                                realm=config.realm,
                                site=user_site)
            except Exception as e:
                msg = _("Error sending private key to server: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e

            try:
                self.set_user_key(username=login_user,
                                key=user_encrypt_priv_key,
                                key_role="encrypt",
                                private=True,
                                force=True,
                                realm=config.realm,
                                site=user_site)
            except Exception as e:
                msg = _("Error sending private key to server: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e

        return ""

    def handle_user_key_import(self, command, subcommand, private_key):
        """ Handle user key import command (sign or encrypt). """
        key_role = "encrypt" if subcommand == "import_encrypt_key" else "sign"
        # Init otpme.
        #self.init()

        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        object_cmd, \
        object_required, \
        object_identifier, \
        command_args = cli.get_opts(command_syntax=command_syntax,
                                    command_line=self.command_line,
                                    command_args=self.command_args)
        try:
            encrypt_key = command_args['encrypt_key']
        except Exception:
            encrypt_key = True

        if not encrypt_key:
            msg = "Cannot import unencrypted key in key mode client"
            raise OTPmeException(msg)

        if not private_key:
            try:
                private_key = command_args['private_key']
            except Exception:
                private_key = None

        if not private_key:
            msg = "No private key received."
            raise OTPmeException(msg)

        # Make sure private key is bytes.
        if isinstance(private_key, str):
            private_key = private_key.encode()

        script_command = [ "encrypt_key" ]
        proc = stuff.run_key_script(username=object_identifier,
                                    call=False,
                                    return_proc=True,
                                    script_command=script_command,
                                    disable_ctrl_c=False)
        proc.stdin.write(private_key)
        proc.stdin.flush()
        proc.stdin.close()
        proc.wait()
        script_stdout = proc.stdout.read()
        script_stderr = proc.stderr.read()
        returncode = proc.returncode
        if returncode != 0:
            self.newline = False
            if script_stderr == "":
                msg = _("Error running key script: {script_stdout}")
                msg = msg.format(script_stdout=script_stdout)
                raise OTPmeException(msg)
            else:
                msg = _("Error running key script: {script_stderr}")
                msg = msg.format(script_stderr=script_stderr)
                raise OTPmeException(msg)

        # Make sure script output is string.
        if isinstance(script_stdout, bytes):
            script_stdout = script_stdout.decode()
        if isinstance(script_stderr, bytes):
            script_stderr = script_stderr.decode()

        if not script_stdout:
            msg = _("Got no key from key script.")
            raise OTPmeException(msg)

        enc_private_key, public_key = script_stdout.split(" ")

        # Send private key to server.
        try:
            self.set_user_key(username=object_identifier,
                            key=enc_private_key,
                            key_role=key_role,
                            private=True,
                            force=True)
        except Exception as e:
            msg = _("Error sending private key to server: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        # Send public key to server.
        try:
            self.set_user_key(username=object_identifier,
                            key=public_key,
                            key_role=key_role,
                            private=False,
                            force=True)
        except Exception as e:
            msg = _("Error sending public key to server: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        return ""

    def handle_shell(self, command_line):
        """ Get a shell on a host.

        A key pair is made for this one session, a remote_access job is
        asked for that names its public half, and the two sides meet at
        the broker under the uuid of that job. The host is checked
        before a word of SSH is spoken -- see lib/rac_client.py, which
        does the work so it can be read and driven without a daemon.

        The session is nothing but SSH between here and the host, so
        whatever carries it cannot read it.
        """
        from otpme.lib import help
        from otpme.lib import rac_client
        help_dict = help.get_cmd_help("shell")
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(command_syntax=help_dict['cmd'],
                                    command_line=list(command_line))
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            return self.get_help(str(e))
        host = command_args.get('host')
        if not host:
            return self.get_help(_("Need a host."))

        login_status = self.get_login_status()
        if not login_status:
            # A shell is asked for by somebody: the job that hands it
            # out is signed with the sign key of whoever asked.
            msg = _("Not logged in. Log in first: otpme-tool login <user>")
            raise OTPmeException(msg)
        self.init()

        if command_args.get('throwaway_key'):
            # A key of its own for this session, and the job carries its
            # public half: the host then lets in that key and no other.
            # It is also the way in that needs nothing but the signature
            # of the job, so the host takes it only from a signer that
            # was given the permission -- otpme-tool add_signer
            # --allow-throwaway-key.
            throwaway_key, public_key = rac_client.generate_throwaway_key()
            session_keys = [throwaway_key]
        else:
            # What the agent holds, which is what ssh would offer. The
            # job names no key, and the host holds them against its own
            # authorized_keys for the user the shell runs as.
            #
            # Only that there is an agent with a key in it is asked
            # here, so a missing one is said before a job is made for
            # nothing. The keys themselves are taken where they are
            # signed with: a connection to an agent does not survive
            # the making of a job (rac_client.get_agent_keys).
            rac_client.check_agent()
            session_keys = None
            public_key = None
        # Asked for before the job is made: a host we cannot tell apart
        # from another is one we must not meet, and finding that out
        # after the job exists would leave one lying around.
        host_public_key = rac_client.get_host_public_key(host)
        job_command = rac_client.build_job_command(host=host,
                                public_key=public_key,
                                user=command_args.get('user'),
                                command=command_args.get('command'),
                                job_ttl=command_args.get('job_ttl'))
        # RAPI: we need the uuid of the job, and the usual client type
        # would write it to the terminal instead of handing it over.
        job_uuid = self.handle_command(command="deploy",
                                    command_line=job_command,
                                    client_type="RAPI")
        if not job_uuid:
            msg = _("No job was made.")
            raise OTPmeException(msg)
        job_uuid = str(job_uuid).strip()

        def cancel_request():
            """ Take the job back, see rac_client.take_job_back().

            All this side has is the way to say it: a command to mgmtd
            over the connection the job was made on.
            """
            def cancel():
                self.handle_command(command="deploy",
                                command_line=["cancel", job_uuid],
                                client_type="RAPI")
            rac_client.take_job_back(job_uuid, cancel=cancel)

        try:
            # Waiting for the host to turn up at the broker, which it
            # does not do at all when it is not there -- and then this
            # waits out the two minutes the broker gives it. So Ctrl+C
            # has to get out of here, and after the job was signed for
            # it did not: see rac_client.interruptible().
            with rac_client.interruptible():
                sock, host_key_blob = rac_client.connect_to_host(job_uuid,
                                        host_public_key=host_public_key)
        except KeyboardInterrupt:
            msg = _("Gave up waiting for a shell on {host}.")
            msg = msg.format(host=host)
            error_message(msg)
            cancel_request()
            sys.exit(rac_client.ABORTED)
        except Exception as e:
            # The wait ran out, or what turned up was not the host the
            # job was for. Either way nobody is going to meet it here.
            cancel_request()
            config.raise_exception()
            # The connection failed and not the command: 255, the way
            # ssh says it. As an exception it ended with 1, or with a
            # traceback, and a script could not tell it from a command
            # that exited with 1.
            error_message(str(e) or e.__class__.__name__)
            sys.exit(rac_client.CONNECTION_FAILED)
        try:
            exit_status, \
            ended_by, \
            reason = rac_client.run_session(sock,
                                    session_keys=session_keys,
                                    host_key_blob=host_key_blob,
                                    host_public_key=host_public_key,
                                    job_uuid=job_uuid,
                                    command=command_args.get('command'))
        except KeyboardInterrupt:
            msg = _("Gave up on the session with {host}.")
            msg = msg.format(host=host)
            error_message(msg)
            cancel_request()
            sys.exit(rac_client.ABORTED)
        except Exception as e:
            # The handshake, the keys or the binding -- a session that
            # never came about. The host it was for is at the other end
            # already, so this says nothing to that one, but the job is
            # spent and must not be waiting for the next host to ask.
            cancel_request()
            config.raise_exception()
            # 255, see above.
            error_message(str(e) or e.__class__.__name__)
            sys.exit(rac_client.CONNECTION_FAILED)
        finally:
            try:
                sock.close()
            except Exception:
                pass
        # Said the way ssh says it, and on stderr: a session that ends
        # without a word leaves the user wondering whether the shell
        # exited or the line broke.
        if ended_by == rac_client.ENDED_LOST:
            if reason:
                msg = _("Connection to {host} closed by remote host: {reason}")
                msg = msg.format(host=host, reason=reason)
            else:
                msg = _("Connection to {host} closed by remote host.")
                msg = msg.format(host=host)
            # What the connection itself has to say about it, where it
            # has anything: a read of nothing on a connection the kernel
            # still calls established is not an end at all.
            if sock.quiet_because:
                msg = f"{msg}\n  {sock.quiet_because}"
            error_message(msg)
            # What ssh exits with when it was the connection and not the
            # command that failed. A lost session has no exit status of
            # its own, so without this it would end as a success.
            sys.exit(rac_client.CONNECTION_FAILED)
        msg = _("Connection to {host} closed.")
        msg = msg.format(host=host)
        message(msg, stderr=True)
        if exit_status:
            sys.exit(exit_status)
        return ""

    def handle_mount(self, command_line):
        from otpme.lib import help
        # The options are those of the help screen, see
        # otpme/lib/help/mount.py.
        help_dict = help.get_cmd_help("mount")
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(command_syntax=help_dict['cmd'],
                                    command_line=list(command_line))
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            return self.get_help(str(e))

        # Nothing given: what is mounted. Read off the mount table, so
        # it needs no login and shows the mounts with a mountpoint of
        # their own as well, which the agent does not know about.
        if not command_args:
            return self.list_mounts()

        # Under the names of the command template. An option that was not
        # given is not in there at all.
        share_id = command_args.get('share')
        mount_point = command_args.get('mount_point')
        # A list already: :[nodes]: in the command template.
        nodes = command_args.get('nodes')
        list_shares = command_args.get('list_shares', False)
        mount_all = command_args.get('mount_all', False)
        umount = command_args.get('umount', False)
        hard = command_args.get('hard', False)
        encrypted = command_args.get('encrypted', False)
        foreground = command_args.get('foreground', False)
        master_password_mount = command_args.get('master_password_mount', False)
        add_share_key = command_args.get('add_share_key', False)

        login_status = self.get_login_status()
        if not login_status:
            raise OTPmeException(_("Not logged in."))

        if share_id:
            # Written without the realm it is one of ours. Done here as
            # well as in mount_share(), because unmounting needs the full
            # ID too: the agent knows a mounted share under the ID the
            # server gave it.
            share_id = stuff.get_share_id(*stuff.split_share_id(share_id))

        if list_shares:
            response = self.send_command(daemon="mgmtd",
                                    command="get_shares",
                                    parse_command_syntax=False,
                                    client_type="RAPI")
            return response

        # Mount all shares.
        if mount_all and not umount:
            if mount_point:
                msg = _("Mountpoint not valid with -a")
                raise OTPmeException(msg)
            if foreground:
                msg = _("--foreground not valid with -a")
                raise OTPmeException(msg)
            if master_password_mount:
                msg = _("--master-password-mount not valid with -a")
                raise OTPmeException(msg)
            if add_share_key:
                msg = _("--add-share-key not valid with -a")
                raise OTPmeException(msg)
            # The agent mounts them, and it takes neither.
            if hard:
                msg = _("--hard not valid with -a")
                raise OTPmeException(msg)
            if nodes:
                msg = _("--nodes not valid with -a")
                raise OTPmeException(msg)
            response = self.send_command(daemon="mgmtd",
                                    command="get_shares",
                                    parse_command_syntax=False,
                                    client_type="RAPI")
            mount_error = False
            for share_id in response:
                sotp_signing = response[share_id]['sotp_signing']
                encrypted = response[share_id]['encrypted']
                nodes = response[share_id]['nodes']
                try:
                    mount_timeout = response[share_id]['mount_timeout']
                except KeyError:
                    mount_timeout = None
                try:
                    self.mount_share(share_id=share_id,
                                    encrypted=encrypted,
                                    hard=hard,
                                    sotp_signing=sotp_signing,
                                    mount_timeout=mount_timeout,
                                    nodes=nodes)
                except Exception as e:
                    msg = _("Failed to mount share: {share_id}: {e}")
                    msg = msg.format(share_id=share_id, e=e)
                    error_message(msg)
                    mount_error = True
            if mount_error:
                msg = _("Mount failure.")
                raise OTPmeException(msg)
            return

        # Umount all shares.
        if mount_all and umount:
            try:
                agent_conn = connections.get("agent")
            except Exception as e:
                msg = _("Error getting agent connection: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e
            # Umount shares.
            try:
                agent_conn.umount_shares()
            except Exception as e:
                msg = _("Error unmounting shares: {error}")
                msg = msg.format(error=e)
                raise Exception(msg) from e
            return

        # Umount share.
        if umount:
            if not share_id:
                msg = _("Command misses share ID.")
                raise OTPmeException(msg)
            try:
                agent_conn = connections.get("agent")
            except Exception as e:
                msg = _("Error getting agent connection: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e
            # Umount shares.
            try:
                agent_conn.umount_shares(shares=[share_id])
            except Exception as e:
                msg = _("Error unmounting shares: {error}")
                msg = msg.format(error=e)
                raise Exception(msg) from e
            return

        # Without a mountpoint the agent mounts the share, at the usual
        # place and with nothing of these: they were dropped without a
        # word, a --master-password-mount mounted with the key of the
        # token and a --hard mount failed its writes all the same.
        if not mount_point:
            given = [
                    ("--nodes", nodes),
                    ("--hard", hard),
                    ("--master-password-mount", master_password_mount),
                    ("--add-share-key", add_share_key),
                    ("--foreground", foreground),
                    ]
            for option, value in given:
                if not value:
                    continue
                msg = _("{option} needs a mountpoint.")
                msg = msg.format(option=option)
                raise OTPmeException(msg)

        return self.mount_share(share_id=share_id,
                                mount_point=mount_point,
                                encrypted=encrypted,
                                hard=hard,
                                nodes=nodes,
                                master_password_mount=master_password_mount,
                                add_share_key=add_share_key,
                                foreground=foreground)

    def list_mounts(self):
        """ The OTPme shares mounted here, one per line. """
        mounts = stuff.get_otpme_mounts()
        if not mounts:
            return ""
        table = PrettyTable(["share", "mountpoint"],
                            header=False,
                            border=False)
        table.align = "l"
        table.padding_width = 0
        table.right_padding_width = 2
        for share_id, mount_point in mounts:
            table.add_row([share_id, mount_point])
        return table.get_string()

    def mount_share(self, share_id, mount_point=None, encrypted=False,
        nodes=None, hard=False, sotp_signing=False, mount_timeout=None,
        master_password_mount=False, add_share_key=False, foreground=False):
        from otpme.lib import cli
        from otpme.lib import multiprocessing
        from otpme.lib.fuse import mount_share
        from otpme.lib.fuse import setreadahead_command
        if add_share_key:
            if not master_password_mount:
                msg = "Need --master-password-mount with --add-share-key"
                raise OTPmeException(msg)
            if config.login_user != "root":
                msg = "You must be root for --add-share-key."
                raise OTPmeException(msg)
        self.init(use_backend=False)
        try:
            login_session_id = self.get_login_session_id()
        except Exception as e:
            msg = f"Unable to get login session ID: {e}"
            raise OTPmeException(msg) from e
        # A share ID is <realm>/<site>/<share>. Written without the realm
        # it is one of ours, and that is the form this fills in -- the
        # server answers under the full ID, so the response is keyed by it.
        try:
            share_realm, \
            share_site, \
            share_name = stuff.split_share_id(share_id)
        except Exception:
            msg = f"Invalid share: {share_id}"
            raise OTPmeException(msg) from None
        share_id = stuff.get_share_id(share_realm, share_site, share_name)
        if nodes is None or mount_point is None:
            command_args = {'share_id':share_id}
            response = self.send_command(daemon="mgmtd",
                                    command="get_share",
                                    command_args=command_args,
                                    parse_command_syntax=False,
                                    client_type="RAPI")
            if nodes is None:
                nodes = response[share_id]['nodes']
            encrypted = response[share_id]['encrypted']
            sotp_signing = response[share_id]['sotp_signing']
            try:
                mount_timeout = response[share_id]['mount_timeout']
            except KeyError:
                mount_timeout = None
            if mount_point is None:
                shares = response
                try:
                    agent_conn = connections.get("agent")
                except Exception as e:
                    msg = _("Error getting agent connection: {e}")
                    msg = msg.format(e=e)
                    raise OTPmeException(msg) from e
                mount_response = agent_conn.mount_shares(shares=shares)
                return mount_response
        if not mount_point:
            msg = "Missing mountpoint."
            raise OTPmeException(msg)
        master_password = None
        if master_password_mount:
            try:
                master_password = cli.read_pass("Master password: ")
            except Exception as e:
                msg = _("Error reading master password from stdin: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e
        os.environ['OTPME_LOGIN_SESSION'] = login_session_id
        if foreground:
            mount_share(share_name,
                        share_site,
                        mount_point,
                        nodes,
                        encrypted,
                        share_realm=share_realm,
                        hard=hard,
                        sotp_signing=sotp_signing,
                        mount_timeout=mount_timeout,
                        master_password=master_password,
                        add_share_key=add_share_key,
                        foreground=foreground)
        else:
            mount_proc = multiprocessing.start_process(name="mount",
                                                    target=mount_share,
                                                    target_args=(share_name, share_site, mount_point, nodes, encrypted),
                                                    target_kwargs={
                                                                    'share_realm'       : share_realm,
                                                                    'master_password'   : master_password,
                                                                    'add_share_key'     : add_share_key,
                                                                    'hard'              : hard,
                                                                    'sotp_signing'      : sotp_signing,
                                                                    'mount_timeout'     : mount_timeout,
                                                                    'foreground'        : False,
                                                                },
                                                    daemon=False)
            mount_proc.join()
            if mount_proc.exitcode != 0:
                msg = f"Failed to mount share: {share_id}"
                raise OTPmeException(msg)
            subprocess.run(setreadahead_command(mount_point))
        return

    def handle_smartcard_detection(self, command, subcommand):
        from otpme.lib.smartcard.utils import detect_smartcard
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        local_command_args = {}
        command_line = list(self.command_line)
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            local_command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=command_line,
                                            command_args=local_command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))
        try:
            sc_types = local_command_args['smartcard_types']
        except KeyError:
            sc_types = []
        supported_smartcards = config.get_supported_smartcards()
        for sc_type in sc_types:
            if sc_type in supported_smartcards:
                continue
            msg = _("Unsupported smartcard type: {sc_type}")
            msg = msg.format(sc_type=sc_type)
            raise OTPmeException(msg)
        found = detect_smartcard(sc_types, detect_only=True, print_devices=True)
        if not found:
            raise OTPmeException(_("No smartcard found."))

    def handle_token_deploy_command(self):
        """ Handle token deploy command. """
        from otpme.lib import json
        from otpme.lib.help import command_map
        # FIXME: make this a config.register_token_deploy(token_type)!!!  
        supported_token_types = config.get_supported_smartcards()

        # Handle --list-token-types option.
        if "--list-token-types" in self.command_line:
            return "\n".join(sorted(supported_token_types))

        # Try to get token type from command line.
        try:
            command_syntax = self.get_command_syntax(command="token", subcommand="deploy")
        except Exception:
            return self.get_help(_("Unknown command: deploy"))

        # Parse command line.
        show_token_help = True
        local_command_args = {}
        command_line = list(self.command_line)
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            local_command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=command_line,
                                            command_args=local_command_args)
        except Exception as e:
            if config.cli_object_type != "main":
                show_token_help = True
            else:
                if str(e) == "help":
                    return self.get_help()
                elif str(e) != "":
                    return self.get_help(str(e))

        smartcard_type = config.cli_object_type

        # Indicates if we have to configure the hardware token
        # or just re-configure the OTPme token for the connected
        # hardware token.
        try:
            no_token_write = local_command_args['no_token_write']
        except Exception:
            no_token_write = False

        try:
            replace = local_command_args['replace']
        except Exception:
            replace = False

        try:
            sc_client_handler = config.get_smartcard_handler(smartcard_type)[0]
        except NotRegistered:
            raise

        if show_token_help:
            # Set token command help.
            # Get command syntax.
            try:
                command_syntax = command_map['token'][smartcard_type]['deploy']['cmd']
            except Exception:
                msg = _("Unknown token type: {smartcard_type}")
                msg = msg.format(smartcard_type=smartcard_type)
                raise OTPmeException(msg) from None

            # Parse command line.
            local_command_args = {}
            try:
                object_cmd, \
                object_required, \
                object_identifier, \
                local_command_args = cli.get_opts(command_syntax=command_syntax,
                                                command_line=list(self.command_line),
                                                command_args=local_command_args)
            except Exception as e:
                if str(e) == "help":
                    return self.get_help()
                elif str(e) != "":
                    msg = str(e)
                    return self.get_help(message=msg)

        try:
            smartcard_client_handler = sc_client_handler(sc_type=smartcard_type,
                                                        token_rel_path=object_identifier)
        except ShowHelp as e:
            return str(e)

        # Init otpme.
        self.init()

        self.command_args['pre_deploy'] = True
        self.command_args['_no_backend_writes'] = True
        pre_deploy_args = smartcard_client_handler.get_pre_deploy_args(command_handler=self,
                                                                    command_args=local_command_args)
        self.command_args['pre_deploy_args'] = pre_deploy_args
        # Build command line for "user deploy_token" command
        try:
            user_name = object_identifier.split("/")[0]
            token_name = object_identifier.split("/")[1]
        except Exception as err:
            msg = _("Invalid token path: {token_path}")
            msg = msg.format(token_path=object_identifier)
            raise OTPmeException(msg) from err
        # Get token type to deploy on server side.
        token_type = smartcard_client_handler.token_type

        self.command_args['replace'] = replace
        self.command_args['smartcard_type'] = smartcard_type
        command_line = [ user_name, token_name, token_type ]
        try:
            pre_deploy_result = self.send_command(daemon="mgmtd",
                                        command="user",
                                        subcommand="deploy_token",
                                        command_line=command_line,
                                        command_args=self.command_args,
                                        client_type="RAPI")
        except Exception as e:
            config.raise_exception()
            msg = _("Unable to deploy token: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        if pre_deploy_result is None:
            return

        deploy_args = smartcard_client_handler.handle_deploy(command_handler=self,
                                                    no_token_write=no_token_write,
                                                    pre_deploy_result=pre_deploy_result,
                                                    command_args=local_command_args)
        # A handler that answers with nothing called the deploy off. That
        # happens when the question whether the slot may be overwritten
        # was not answered with yes (yubikey_hotp, yubikey_hmac). Sending
        # it on would encode it as JSON null, and the server would hand
        # that to the deploy method of the token.
        if deploy_args is None:
            return _("Token deploy aborted.")

        # Encode token deploy data (e.g. token keys)
        deploy_data = json.encode(deploy_args, encoding="hex")
        self.command_args['_no_backend_writes'] = False
        self.command_args['_use_cached_objects'] = True
        self.command_args['deploy_data'] = deploy_data
        self.command_args['pre_deploy'] = False
        self.command_args['replace'] = True
        self.command_args['force'] = True
        command_line = [ user_name, token_name, token_type ]
        deploy_message = self.send_command(daemon="mgmtd",
                                        command="user",
                                        subcommand="deploy_token",
                                        command_line=command_line,
                                        command_args=self.command_args)
        return deploy_message

    def handle_token_resync_command(self):
        """ Handle token resync command. """
        def get_login_token():
            try:
                response = self.get_login_token()
                status = True
            except Exception as e:
                response = str(e)
                status = False
            if status:
                msg = _("Unsing login token: {response}")
                msg = msg.format(response=response)
                message(msg)
                return response

        # Set function to get default object.
        self.get_default_object = get_login_token
        # Try to resync token.
        self.send_command(daemon="mgmtd")
        # Trigger resync of token data (e.g. token counter) after resync of token.
        self.send_command(daemon="hostd", command="sync_token_data")
        return

    def handle_enc_key_type_command(self, command, subcommand):
        """ Handle user enc key type command. """
        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        local_command_args = {}
        command_line = list(self.command_line)
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            local_command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=command_line,
                                            command_args=local_command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))

        login_user = object_identifier

        if subcommand == "get_enc_key_type":
            return self.get_user_enc_key_type(login_user)
        elif subcommand == "get_sign_key_type":
            return self.get_user_sign_key_type(login_user)
        else:
            msg = _("Unknown command: {command}")
            msg = msg.format(command=subcommand)
            raise OTPmeException(msg)

    def handle_user_dump_key_command(self, command, subcommand):
        """ Handle user dump key command. """
        # Init otpme.
        #init_otpme()
        self.init()

        ## Get login user.
        #login_user = config.login_user
        #if not login_user:
        #    login_user = config.system_user()

        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        local_command_args = {}
        command_line = list(self.command_line)
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            local_command_args = cli.get_opts(command_syntax=command_syntax,
                                            command_line=command_line,
                                            command_args=local_command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))

        login_user = object_identifier

        # Get key mode of users private key (server or client).
        try:
            key_mode = self.get_user_key_mode(login_user)
        except Exception as e:
            config.raise_exception()
            msg = _("Error getting key mode: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        if not key_mode:
            msg = _("Unable to get users key mode. Private key missing?")
            raise OTPmeException(msg)

        # Read key pass from stdin if needed.
        if "--stdin-pass" in self.command_line:
            if config.read_stdin_pass:
                msg = _("--stdin-pass option conflicts with global option.")
                raise OTPmeException(msg)
            try:
                password = sys.stdin.readline().replace("\n", "")
                if key_mode == "server":
                    self.command_args['password'] = password
            except Exception:
                pass

        # Get user site.
        hostd_conn = connections.get("hostd")
        user_site = hostd_conn.get_user_site(login_user)

        if key_mode == "server":
            # Get private key.
            user_key = self.send_command(daemon="mgmtd",
                                        site=user_site,
                                        client_type="RAPI")
            self.newline = True

        if key_mode == "client":
            # When dumping an key that is located on the client side we need to call
            # users key script.
            try:
                unencrypted = local_command_args['decrypt']
            except Exception:
                unencrypted = False
            try:
                private = local_command_args['private']
            except Exception:
                private = False

            if private and unencrypted:
                # Map subcommand to script role: dump_sign_key → sign etc.
                key_role = "encrypt" if subcommand == "dump_encrypt_key" else "sign"
                script_command = [ 'export_key', key_role ]
                script_status, \
                script_stdout, \
                script_stderr, \
                script_pid = stuff.run_key_script(username=login_user,
                                                key_pass=self.user_key_pass,
                                                script_command=script_command)
                if script_status != 0:
                    raise OTPmeException(script_stderr)

                # Get private key from script stdout.
                user_key = script_stdout
            else:
                # Get private or public key.
                try:
                    user_key = self.send_command(daemon="mgmtd",
                                                site=user_site,
                                                client_type="RAPI")
                except Exception as e:
                    error_message(f"Failed to get user key: {e}")
                    raise
                self.newline = True

        return user_key

    def handle_cluster_status(self, command, subcommand):
        """ Handle auth command. """
        from termcolor import colored
        from otpme.lib import multiprocessing
        from otpme.lib.daemon.controld import ControlDaemon
        register_module("otpme.lib.classes.realm")

        # Init otpme.
        self.init()

        # Without a join there is no host data to read the type from.
        if not config.uuid:
            msg = _("Host is not a realm member.")
            raise OTPmeException(msg)
        if config.host_data['type'] == "host":
            msg = "This is not a cluster node."
            raise OTPmeException(msg)
        if config.system_user() != "root":
            msg = ("You must be root for this command.")
            raise OTPmeException(msg)

        control_daemon = ControlDaemon(config.controld_pidfile)
        if not control_daemon.status(quiet=True)[0]:
            msg = "OTPme daemon not running."
            raise OTPmeException(msg)

        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        command_line = list(self.command_line)
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            command_args = cli.get_opts(command_syntax=command_syntax,
                                        command_line=command_line,
                                        command_args={})
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                return self.get_help(str(e))

        try:
            diff_data = command_args['diff_data']
        except KeyError:
            diff_data = False

        try:
            full_data_diff = command_args['full_data_diff']
        except KeyError:
            full_data_diff = False

        try:
            full_index_diff = command_args['full_index_diff']
        except KeyError:
            full_index_diff = False

        def get_node_data(node, data_dict, full=False, full_index=False):
            msg = _("Reading cluster data from node: {node_name}")
            msg = msg.format(node_name=node.name)
            print(msg)
            master_node = None
            node_status = data_dict['node_status']
            node_checksums = data_dict['node_checksums']
            socket_uri = stuff.get_daemon_socket("clusterd", node.name)
            try:
                clusterd_conn = connections.get(daemon="clusterd",
                                                socket_uri=socket_uri,
                                                interactive=False,
                                                timeout=600)
            except Exception as e:
                config.raise_exception()
                log_msg = _("Failed to get cluster connection: {node_name}: {e}", log=True)[1]
                log_msg = log_msg.format(node_name=node.name, e=e)
                self.logger.warning(log_msg)
                try:
                    node_status[node.name]['status'] = "Offline"
                except Exception:
                    node_status[node.name] = {'status':"Offline"}
                return
            try:
                # Get master node.
                x_master_node = clusterd_conn.get_master_node()
                try:
                    node_status[node.name]['master'] = x_master_node
                except Exception:
                    node_status[node.name] = {'master':x_master_node}
            except Exception as e:
                x_master_node = None
            if not master_node:
                master_node = x_master_node
            if node.name == master_node:
                data_dict['master_node'] = master_node
                data_dict['cluster_status'] = clusterd_conn.get_cluster_status()
            try:
                # Get cluster quorum.
                quorum = clusterd_conn.get_cluster_quorum()
                try:
                    node_status[node.name]['quorum'] = quorum
                except Exception:
                    node_status[node.name] = {'quorum':quorum}
            except Exception as e:
                try:
                    node_status[node.name]['status'] = "Offline"
                except Exception:
                    node_status[node.name] = {'status':"Offline"}
                return
            try:
                # Get cluster checksums.
                if full:
                    node_checksums[node.name] = clusterd_conn.get_full_checksums()
                elif full_index:
                    node_checksums[node.name] = clusterd_conn.get_index_checksums()
                else:
                    node_checksums[node.name] = clusterd_conn.get_checksums()
            except Exception as e:
                log_msg = _("Checksum request failed: {e}", log=True)[1]
                log_msg = log_msg.format(e=e)
                self.logger.warning(log_msg)
                node_checksums[node.name] = {}
                node_checksums[node.name]['objects_checksum'] = f"Request failed: {e}"
                node_checksums[node.name]['data_checksum'] = f"Request failed: {e}"
                node_checksums[node.name]['sessions_checksum'] = f"Request failed: {e}"
                try:
                    node_status[node.name]['status'] = "Error"
                except Exception:
                    node_status[node.name] = {'status':"Error"}
                return
            finally:
                clusterd_conn.close()
            try:
                node_status[node.name]['status'] = "Online"
            except Exception:
                node_status[node.name] = {'status':"Online"}

        result = backend.search(object_type="node",
                                attribute="uuid",
                                value="*",
                                realm=config.realm,
                                site=config.site,
                                return_type="instance")
        data_dict = {
                    'node_status'   : {},
                    'node_checksums': {},
                    'master_node'   : None,
                    'cluster_status': False,
                    }
        nodes = []
        for node in result:
            if not node.enabled:
                data_dict['node_status'][node.name] = {}
                data_dict['node_status'][node.name]['status'] = False
                continue
            nodes.append(node)
        nodes_count = len(nodes)
        node_threads = {}
        for node in nodes:
            full = False
            if nodes_count >= 2:
                if full_data_diff:
                    full = True
            full_index = False
            if nodes_count >= 2:
                if full_index_diff:
                    full_index = True
            node_data_thread = multiprocessing.start_thread(name=node.name,
                                                        target=get_node_data,
                                                        target_args=(node, data_dict),
                                                        target_kwargs={
                                                                    'full'      : full,
                                                                    'full_index': full_index,
                                                                    },
                                                        daemon=True)
            node_threads[node.name] = node_data_thread

        for node_name in node_threads:
            node_thread = node_threads[node_name]
            node_thread.join()

        node_status = data_dict['node_status']
        node_checksums = data_dict['node_checksums']
        master_node = data_dict['master_node']
        cluster_status = data_dict['cluster_status']

        do_diff_data = False
        do_diff_objects = False
        do_diff_sessions = False
        cluster_in_sync = True
        nodes_in_sync = list(node_checksums.keys())
        if master_node:
            try:
                master_data_checksum = node_checksums[master_node]['data_checksum']
                master_objects_checksum = node_checksums[master_node]['objects_checksum']
                master_sessions_checksum = node_checksums[master_node]['sessions_checksum']
            except KeyError:
                master_data_checksum = None
                master_objects_checksum = None
                master_sessions_checksum = None
            if master_data_checksum:
                for node_name in list(nodes_in_sync):
                    if node_name == master_node:
                        continue
                    # Check objects checksum.
                    if master_objects_checksum != node_checksums[node_name]['objects_checksum']:
                        do_diff_objects = True
                        cluster_in_sync = False
                        try:
                            nodes_in_sync.remove(node_name)
                        except ValueError:
                            pass
                    # Check data checksum.
                    if master_data_checksum != node_checksums[node_name]['data_checksum']:
                        do_diff_data = True
                        cluster_in_sync = False
                        try:
                            nodes_in_sync.remove(node_name)
                        except ValueError:
                            pass
                    # Check sessions checksum.
                    if master_sessions_checksum != node_checksums[node_name]['sessions_checksum']:
                        do_diff_sessions = True
                        cluster_in_sync = False
                        try:
                            nodes_in_sync.remove(node_name)
                        except ValueError:
                            pass

        if cluster_status:
            cstring = "Cluster status: Online"
            cstring = colored(cstring, "green")
        else:
            cstring = "Cluster status: Offline"
            cstring = colored(cstring, "red")

        own_site = backend.get_object(uuid=config.site_uuid)
        if own_site.required_votes:
            wstring = f"(Warning: required votes set to {own_site.required_votes})"
            wstring = colored(wstring, "yellow")
            cstring = f"{cstring} {wstring}"

        cluster_status_str = [cstring]

        diff_objects = []
        missing_objects = []
        for x_node in sorted(node_status):
            try:
                x_node_status = node_status[x_node]['status']
            except KeyError:
                x_node_status = "Unknown"
            if not x_node_status:
                x_status_line = f"{x_node} Disabled"
                x_status_line = colored(x_status_line, 'light_grey')
                cluster_status_str.append(x_status_line)
                continue
            try:
                x_node_master = node_status[x_node]['master']
            except KeyError:
                x_node_master = "Unknown"
            try:
                x_node_quorum = node_status[x_node]['quorum']
            except KeyError:
                x_node_quorum = "Unknown"
            if x_node_status == "Offline":
                x_status_line = f"{x_node} (Offline)"
                x_status_line = colored(x_status_line, "red")
            elif x_node_status == "Error":
                x_status_line = f"{x_node} (Error)"
                x_status_line = colored(x_status_line, "red")
            else:
                try:
                    data_checksum = node_checksums[x_node]['data_checksum']
                except KeyError:
                    data_checksum = None
                try:
                    objects_checksum = node_checksums[x_node]['objects_checksum']
                except KeyError:
                    objects_checksum = None
                try:
                    sessions_checksum = node_checksums[x_node]['sessions_checksum']
                except KeyError:
                    sessions_checksum = None
                x_status_line = f"{x_node} (Quorum: {x_node_quorum}) (Master: {x_node_master}) (Objects: {objects_checksum}) (Data: {data_checksum}) (Sessions: {sessions_checksum})"
                if x_node_master == "Unknown":
                    x_status_line = colored(x_status_line, 'red')
                else:
                    if x_node_quorum:
                        if x_node in nodes_in_sync:
                            x_status_line = colored(x_status_line, 'green')
                        else:
                            x_status_line = colored(x_status_line, 'yellow')
                    else:
                            x_status_line = colored(x_status_line, 'yellow')
            cluster_status_str.append(x_status_line)

        if diff_data and not cluster_in_sync:
            diffable_nodes = sorted([
                n for n in node_checksums
                if node_status.get(n, {}).get('status') == "Online"
            ])

            def _build_oid_map(key):
                oid_map = {}
                for _n in diffable_nodes:
                    cs_dict = node_checksums[_n].get(key) or {}
                    for _oid, _cs in cs_dict.items():
                        oid_map.setdefault(_oid, {})[_n] = _cs
                return oid_map

            def _emit_diff(oid_map, label):
                for _oid in sorted(oid_map):
                    present = oid_map[_oid]
                    missing = [n for n in diffable_nodes if n not in present]
                    checksums = set(present.values())
                    if missing:
                        msg = _("{label} {oid} missing on: {nodes} (present on: {present}).")
                        msg = msg.format(label=label,
                                        oid=_oid,
                                        nodes=", ".join(sorted(missing)),
                                        present=", ".join(sorted(present.keys())))
                        missing_objects.append(colored(msg, 'red'))
                    elif len(checksums) > 1:
                        parts = [f"{n}={present[n]}" for n in sorted(present)]
                        msg = _("{label} {oid} differs: {parts}")
                        msg = msg.format(label=label,
                                        oid=_oid,
                                        parts=", ".join(parts))
                        diff_objects.append(colored(msg, 'yellow'))

            if len(diffable_nodes) >= 2:
                if do_diff_objects:
                    _emit_diff(_build_oid_map('object_checksums'), _("Object"))
                if do_diff_data:
                    _emit_diff(_build_oid_map('data_checksums'), _("Data object"))
                if do_diff_sessions:
                    _emit_diff(_build_oid_map('session_checksums'), _("Session"))

        diff_details = diff_objects + missing_objects
        if diff_details:
            msg = _("Misses: {missing_objects_len}")
            msg = msg.format(missing_objects_len=len(missing_objects))
            diff_details.append(msg)
            msg = _("Diffs: {diff_objects_len}")
            msg = msg.format(diff_objects_len=len(diff_objects))
            diff_details.append(msg)
            diff_details.append("")
            cluster_status_str = diff_details + cluster_status_str

        cluster_status_str = "\n".join(cluster_status_str)
        return cluster_status_str

    def check_node_vote_status(self, node_name):
        try:
            hostd_conn = connections.get("hostd")
        except Exception as e:
            msg, log_msg = _("Failed to get hostd connection: {e}", log=True)
            msg = msg.format(e=e)
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            raise OTPmeException(msg) from e
        try:
            socket_uri = hostd_conn.get_daemon_socket("clusterd", node_name)
        except Exception as e:
            msg, log_msg = _("Failed to get daemon socket from hostd: {e}", log=True)
            msg = msg.format(e=e)
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            raise OTPmeException(msg) from e
        try:
            clusterd_conn = connections.get("clusterd",
                                            timeout=30,
                                            socket_uri=socket_uri)
        except Exception as e:
            msg, log_msg = _("Failed to get node connection: {node_name}: {e}", log=True)
            msg = msg.format(node_name=node_name, e=e)
            log_msg = log_msg.format(node_name=node_name, e=e)
            self.logger.warning(log_msg)
            raise OTPmeException(msg) from e
        try:
            node_vote = clusterd_conn.get_node_vote()
        except Exception as e:
            msg = _("Node vote check failed: {node_name}: {e}")
            msg = msg.format(node_name=node_name, e=e)
            raise OTPmeException(msg) from e
        if not node_vote or node_vote.get('vote', 0) == 0:
            msg = _("Node not ready.")
            raise OTPmeException(msg)

    def check_node_sync_status(self, node_name):
        try:
            hostd_conn = connections.get("hostd")
        except Exception as e:
            msg, log_msg = _("Failed to get hostd connection: {e}", log=True)
            msg = msg.format(e=e)
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            raise OTPmeException(msg) from e
        try:
            socket_uri = hostd_conn.get_daemon_socket("clusterd", node_name)
        except Exception as e:
            msg, log_msg = _("Failed to get daemon socket from hostd: {e}", log=True)
            msg = msg.format(e=e)
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            raise OTPmeException(msg) from e
        try:
            clusterd_conn = connections.get("clusterd",
                                            timeout=30,
                                            socket_uri=socket_uri)
        except Exception as e:
            msg, log_msg = _("Failed to get node connection: {node_name}: {e}", log=True)
            msg = msg.format(e=e)
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            raise OTPmeException(msg) from e
        try:
            master_sync_status = clusterd_conn.get_master_sync_status()
        except Exception as e:
            msg = _("Master sync check failed: {node_name}: {e}")
            msg = msg.format(node_name=node_name, e=e)
            raise OTPmeException(msg) from e
        if not master_sync_status:
            msg = _("Node master sync not finished.")
            raise OTPmeException(msg)
        try:
            node_sync_status = clusterd_conn.get_node_sync_status()
        except Exception as e:
            msg = _("Node sync check failed: {node_name}: {e}")
            msg = msg.format(node_name=node_name, e=e)
            raise OTPmeException(msg) from e
        if not node_sync_status:
            msg = _("Node not in sync.")
            raise OTPmeException(msg)

    def start_master_failover(self, node_name):
        try:
            hostd_conn = connections.get("hostd")
        except Exception as e:
            msg, log_msg = _("Failed to get hostd connection: {e}", log=True)
            msg = msg.format(e=e)
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            raise OTPmeException(msg) from e
        try:
            socket_uri = hostd_conn.get_daemon_socket("clusterd", node_name)
        except Exception as e:
            msg, log_msg = _("Failed to get daemon socket from hostd: {e}", log=True)
            msg = msg.format(e=e)
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            raise OTPmeException(msg) from e
        try:
            clusterd_conn = connections.get("clusterd",
                                            timeout=30,
                                            socket_uri=socket_uri)
        except Exception as e:
            msg, log_msg = _("Failed to get master node connection: {node_name}: {e}", log=True)
            msg = msg.format(node_name=node_name, e=e)
            log_msg = log_msg.format(node_name=node_name, e=e)
            self.logger.warning(log_msg)
            raise OTPmeException(msg) from e

        try:
            clusterd_conn.start_master_failover()
        except Exception as e:
            msg = _("Failed to start master failover: {node_name}: {e}")
            msg = msg.format(node_name=node_name, e=e)
            raise OTPmeException(msg) from e
        finally:
            clusterd_conn.close()

    def handle_required_votes(self, required_votes):
        """ Handle required quorum command. """
        register_module("otpme.lib.classes.realm")
        register_module("otpme.lib.daemon.clusterd")
        if config.system_user() != "root":
            msg = _("You must be root for this command.")
            raise OTPmeException(msg)
        # Init otpme.
        self.init()
        # Get our node.
        this_node_name = config.host_data['name']
        result = backend.search(object_type="node",
                                attribute="name",
                                value=this_node_name,
                                return_type="instance")
        if not result:
            msg = _("Unknown node: {this_node_name}")
            msg = msg.format(this_node_name=this_node_name)
            msg = colored(msg, 'red')
            raise OTPmeException(msg)

        this_node = result[0]
        if not this_node.enabled:
            msg = _("Node disabled.")
            msg = colored(msg, 'red')
            raise OTPmeException(msg)

        # Get socket uri.
        try:
            hostd_conn = connections.get("hostd")
        except Exception as e:
            log_msg = _("Failed to get hostd connection: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            return
        try:
            socket_uri = hostd_conn.get_daemon_socket("clusterd", this_node.name)
        except Exception as e:
            msg, log_msg = _("Failed to get daemon socket from hostd: {e}", log=True)
            msg = msg.format(e=e)
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            return msg
        # Get connection to node.
        try:
            clusterd_conn = connections.get("clusterd",
                                            timeout=30,
                                            socket_uri=socket_uri)
        except Exception as e:
            config.raise_exception()
            msg, log_msg = _("Failed to get cluster connection: {this_node}: {e}", log=True)
            msg = msg.format(this_node=this_node.name, e=e)
            log_msg = log_msg.format(this_node=this_node.name, e=e)
            self.logger.warning(log_msg)
            return msg
        # Set required votes.
        try:
            result = clusterd_conn.set_required_votes(required_votes)
        except Exception as e:
            msg = str(e)
            log_msg = msg
            self.logger.warning(log_msg)
            config.raise_exception()
            return msg

        return result

    def handle_master_failover(self, new_master=None,
        random_node=False, wait=False):
        """ Handle master failover command. """
        import secrets
        from termcolor import colored
        register_module("otpme.lib.classes.realm")
        register_module("otpme.lib.daemon.clusterd")
        if config.system_user() != "root":
            msg = _("You must be root for this command.")
            raise OTPmeException(msg)
        # Init otpme.
        #init_otpme()
        self.init()
        # Get this node.
        this_node_name = config.host_data['name']
        result = backend.search(object_type="node",
                                attribute="name",
                                value=this_node_name,
                                return_type="instance")
        if not result:
            msg = _("Unknown node: {this_node_name}")
            msg = msg.format(this_node_name=this_node_name)
            msg = colored(msg, 'red')
            raise OTPmeException(msg)

        this_node = result[0]
        if not this_node.enabled:
            msg = _("Node disabled.")
            msg = colored(msg, 'red')
            raise OTPmeException(msg)

        master_node = config.get_master_node()
        if random_node:
            if this_node.name != master_node:
                msg = _("Node not the master node.")
                msg = colored(msg, 'red')
                return msg
        elif new_master:
            result = backend.search(object_type="node",
                                    attribute="name",
                                    value=new_master,
                                    realm=config.realm,
                                    site=config.site)
            if not result:
                msg = _("Unknown node: {new_master}")
                msg = msg.format(new_master=new_master)
                msg = colored(msg, 'red')
                return msg
        else:
            if not config.force:
                if this_node.name == master_node:
                    msg = _("Node already master node.")
                    msg = colored(msg, 'red')
                    return msg

        msg = _("Checking for cluster quorum...")
        msg = colored(msg, 'green')
        print(msg)
        try:
            hostd_conn = connections.get("hostd")
        except Exception as e:
            log_msg = _("Failed to get hostd connection: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            return

        try:
            socket_uri = hostd_conn.get_daemon_socket("clusterd", this_node.name)
        except Exception as e:
            msg, log_msg = _("Failed to get daemon socket from hostd: {e}", log=True)
            msg = msg.format(e=e)
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            return msg
        try:
            clusterd_conn = connections.get("clusterd",
                                            timeout=30,
                                            socket_uri=socket_uri)
        except Exception as e:
            config.raise_exception()
            msg, log_msg = _("Failed to get cluster connection: {this_node}: {e}", log=True)
            msg = msg.format(this_node=this_node.name, e=e)
            log_msg = log_msg.format(this_node=this_node.name, e=e)
            self.logger.warning(log_msg)
            return msg

        try:
            this_node_quorum = clusterd_conn.get_cluster_quorum()
        except Exception as e:
            msg, log_msg = _("Failed to get cluster quorum: {this_node}: {e}", log=True)
            msg = msg.format(this_node=this_node.name, e=e)
            log_msg = log_msg.format(this_node=this_node.name, e=e)
            self.logger.warning(log_msg)
            config.raise_exception()
            return msg
        if not this_node_quorum:
            msg = _("No cluster quorum.")
            msg = colored(msg, 'red')
            return msg
        if random_node:
            msg = _("Trying to find a node to switch to...")
            msg = colored(msg, 'green')
            print(msg)
            # Get all member nodes
            try:
                member_nodes = clusterd_conn.get_member_nodes()
            except Exception as e:
                msg, log_msg = _("Failed to get cluster nodes: {this_node}: {e}", log=True)
                msg = msg.format(this_node=this_node.name, e=e)
                log_msg = log_msg.format(this_node=this_node.name, e=e)
                self.logger.warning(log_msg)
                return msg
            try:
                member_nodes.remove(this_node.name)
            except ValueError:
                pass
            # Try to find new master node.
            while True:
                if len(member_nodes) == 0:
                    msg = _("Master failover failed: Unable to find node to switch to.")
                    msg = colored(msg, 'red')
                    return msg
                new_master_node = secrets.choice(member_nodes)
                if not wait:
                    member_nodes.remove(new_master_node)
                try:
                    self.check_node_sync_status(new_master_node)
                except Exception as e:
                    log_msg = _("Will not switch to unsync node: {new_master_node}: {e}", log=True)[1]
                    log_msg = log_msg.format(new_master_node=new_master_node, e=e)
                    self.logger.debug(log_msg)
                    continue
                try:
                    self.check_node_vote_status(new_master_node)
                except Exception as e:
                    log_msg = _("Will not switch to unsync node: {new_master_node}: {e}", log=True)[1]
                    log_msg = log_msg.format(new_master_node=new_master_node, e=e)
                    self.logger.debug(log_msg)
                    continue
                break

            msg = _("Will switch to node: {new_master_node}")
            msg = msg.format(new_master_node=new_master_node)
            msg = colored(msg, 'green')
            print(msg)

            if master_node:
                msg = _("Setting master failover status on current master node: {master_node}")
                msg = msg.format(master_node=master_node)
                msg = colored(msg, 'green')
                print(msg)
                while True:
                    try:
                        self.start_master_failover(master_node)
                        msg = _("Master node ready...")
                        msg = colored(msg, 'green')
                        print(msg)
                        break
                    except Exception as e:
                        msg = str(e)
                        if not wait:
                            return msg
                        # Not as fast as the loop can go: the master
                        # says no for as long as a management job runs,
                        # and every round opens a connection to it and
                        # writes the same line to the screen.
                        msg = colored(msg, 'red')
                        print(msg)
                        time.sleep(1)
            msg = _("Trying to switch to new master node: {new_master_node}")
            msg = msg.format(new_master_node=new_master_node)
            msg = colored(msg, 'green')
            print(msg)
            try:
                socket_uri = hostd_conn.get_daemon_socket("clusterd", new_master_node)
            except Exception as e:
                msg, log_msg = _("Failed to get daemon socket from hostd: {e}", log=True)
                msg = msg.format(e=e)
                log_msg = log_msg.format(e=e)
                self.logger.warning(log_msg)
                return msg
            try:
                clusterd_conn = connections.get("clusterd",
                                                timeout=30,
                                                socket_uri=socket_uri)
            except Exception as e:
                config.raise_exception()
                msg, log_msg = _("Failed to get cluster connection: {new_master_node}: {e}", log=True)
                msg = msg.format(new_master_node=new_master_node, e=e)
                log_msg = log_msg.format(new_master_node=new_master_node, e=e)
                self.logger.warning(log_msg)
                return msg
            try:
                # Do master failover.
                failover_status = clusterd_conn.do_master_failover()
                failover_status = colored(failover_status, 'green')
            except Exception as e:
                failover_status = f"Master failover failed: {e}"
                failover_status = colored(failover_status, 'red')
            return failover_status

        new_master_node = this_node.name
        if new_master:
            new_master_node = new_master

        if new_master_node == master_node:
            msg = _("Node already the master node: {new_master_node}")
            msg = msg.format(new_master_node=new_master_node)
            msg = colored(msg, 'red')
            return msg

        msg = _("Checking node sync status: {new_master_node}")
        msg = msg.format(new_master_node=new_master_node)
        msg = colored(msg, 'green')
        print(msg)
        while True:
            # Both, and both before the role is moved: a vote other than
            # zero says the node could be master, the sync status says it
            # has what the role needs. The first used to end the loop by
            # itself, so the second was only ever asked of a node that
            # had just answered with a zero -- which is the one case
            # where the answer was known already. The random path asks
            # both, and that is what was meant here too.
            try:
                self.check_node_vote_status(new_master_node)
                self.check_node_sync_status(new_master_node)
            except Exception as e:
                msg, log_msg = _("Will not switch to node that is not ready: {new_master_node}: {e}", log=True)
                msg = msg.format(new_master_node=new_master_node, e=e)
                log_msg = log_msg.format(new_master_node=new_master_node, e=e)
                self.logger.debug(log_msg)
                msg = colored(msg, 'red')
                if not wait:
                    return msg
                print(msg)
                time.sleep(1)
                continue
            break
        try:
            socket_uri = hostd_conn.get_daemon_socket("clusterd", new_master_node)
        except Exception as e:
            msg, log_msg = _("Failed to get daemon socket from hostd: {e}", log=True)
            msg = msg.format(e=e)
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            return msg
        try:
            clusterd_conn = connections.get("clusterd",
                                            timeout=30,
                                            socket_uri=socket_uri)
        except Exception as e:
            config.raise_exception()
            msg, log_msg = _("Failed to get cluster connection: {new_master_node}: {e}", log=True)
            msg = msg.format(new_master_node=new_master_node, e=e)
            log_msg = log_msg.format(new_master_node=new_master_node, e=e)
            self.logger.warning(log_msg)
            return msg
        if master_node:
            msg = _("Setting master failover status on current master node: {master_node}")
            msg = msg.format(master_node=master_node)
            msg = colored(msg, 'green')
            print(msg)
            while True:
                try:
                    self.start_master_failover(master_node)
                    msg = _("Master node ready...")
                    msg = colored(msg, 'green')
                    print(msg)
                    break
                except Exception as e:
                    msg = str(e)
                    if not wait:
                        return msg
                    # Not as fast as the loop can go, see above.
                    msg = colored(msg, 'red')
                    print(msg)
                    time.sleep(1)
        msg = _("Trying to switch to new master node: {new_master_node}")
        msg = msg.format(new_master_node=new_master_node)
        msg = colored(msg, 'green')
        print(msg)
        try:
            # Do master failover.
            failover_status = clusterd_conn.do_master_failover()
            failover_status = colored(failover_status, 'green')
        except Exception as e:
            failover_status = f"Master failover failed: {e}"
            failover_status = colored(failover_status, 'red')

        return failover_status

    def handle_cert_command(self, command, subcommand, command_line):
        """ Handle auth command. """
        from otpme.lib import filetools
        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)
        object_cmd, \
        object_required, \
        object_list, \
        command_args = cli.get_opts(command_syntax=command_syntax,
                                    command_line=command_line,
                                    command_args=self.command_args)
        try:
            cert_out_file = command_args.pop('cert_out_file')
        except Exception:
            return self.get_help()

        # With --csr the key stays where the request was made, and
        # there is no key to write.
        key_out_file = command_args.pop('key_out_file', None)
        if command_args.get('cert_req'):
            if key_out_file:
                msg = _("With --csr there is no key file to write.")
                raise OTPmeException(msg)
        elif not key_out_file:
            return self.get_help()

        result = self.send_command(daemon="mgmtd",
                                command=command,
                                subcommand=subcommand,
                                object_list=object_list,
                                command_line=command_line,
                                command_args=command_args,
                                parse_command_syntax=False,
                                interactive=True,
                                client_type="RAPI")
        try:
            client_cert_pem = result[0]
            client_key_pem = result[1]
        except Exception:
            msg = _("Invalid server response.")
            raise OTPmeException(msg) from None
        try:
            filetools.create_file(cert_out_file,
                                content=client_cert_pem,
                                mode=0o660)
        except Exception as e:
            msg = _("Error writing cert file: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        if not key_out_file:
            return
        try:
            filetools.create_file(key_out_file,
                                content=client_key_pem,
                                mode=0o600)
        except Exception as e:
            msg = _("Error writing key file: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

    def handle_auth_command(self, command, subcommand, command_line):
        """ Handle auth command. """
        register_module("otpme.lib.classes.realm")
        self.init(use_backend=False, load_host_data=False)
        cache.init()
        cache.enable()
        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command, subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)
        object_cmd, \
        object_required, \
        object_list, \
        command_args = cli.get_opts(command_syntax=command_syntax,
                                    command_line=command_line,
                                    command_args=self.command_args)

        try:
            use_socket = command_args.pop('use_socket')
        except Exception:
            use_socket = False

        socket_uri = None
        if use_socket:
            socket_uri = config.authd_socket_path

        result = self.send_command(daemon="authd",
                                command=subcommand,
                                command_line=command_line,
                                command_args=command_args,
                                parse_command_syntax=False,
                                socket_uri=socket_uri,
                                timeout=120,
                                interactive=False)
        return result

    def handle_key_script_command(self, subcommand):
        """ Handle key script commands. """
        # Init otpme.
        if config.use_api:
            #init_otpme()
            self.init()
        # Will hold private key passphrase.
        key_pass = None
        # Will hold AES key passphrase.
        aes_pass = None

        # Get login user.
        login_user = config.login_user
        if not login_user:
            login_user = config.system_user()

        # Get command syntax.
        try:
            command_syntax = self.get_command_syntax(command=self.command,
                                                    subcommand=subcommand)
        except Exception:
            msg = _("Unknown command: {subcommand}")
            msg = msg.format(subcommand=subcommand)
            return self.get_help(msg)

        # Parse command line.
        local_command_args = {}
        try:
            object_cmd, \
            object_required, \
            object_identifier, \
            local_command_args = cli.get_opts(command_syntax=command_syntax,
                                                command_line=self.command_line,
                                                command_args=local_command_args)
        except Exception as e:
            if str(e) == "help":
                return self.get_help()
            elif str(e) != "":
                raise OTPmeException(str(e)) from e

        # Get filenames.
        file1 = local_command_args['file1']
        file2 = local_command_args['file2']

        # Command line we have to pass to key script.
        script_command = subcommand.split(" ")

        # Get key mode of users private key (server or client).
        try:
            key_mode = self.get_user_key_mode(login_user)
        except Exception as e:
            msg = _("Error getting key mode: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        if key_mode == "server":
            script_command.append("--server-key")

        # Get script options:
        # -u: Username which public key to use for encrpytion.
        # --rsa: Use plain RSA encrpytion.
        # --no-rsa: Disable use of RSA public keys for encryption of AES keys.
        #        to secure AES key).
        # --pass: Password to use for de/encrpytion (AES only)
        # --stdin-pass: Read RSA/AES key passphrase from stdin.
        try:
            username = local_command_args['username']
            script_command.append("-u")
            script_command.append(username)
        except Exception:
            pass
        try:
            if local_command_args['use_rsa']:
                script_command.append("--rsa")
        except Exception:
            pass
        try:
            if local_command_args['no_rsa']:
                script_command.append("--no-rsa")
        except Exception:
            pass
        try:
            if local_command_args['force_pass']:
                script_command.append("--force-pass")
        except Exception:
            pass

        # Which passphrase a password given here is. sign: the one of the
        # private key. encrypt: the one the AES key is protected with --
        # with a key instead it is not used, nothing is asked for then.
        # decrypt: either, and the file says which, so it goes to both
        # and the other one stays unused. It went to the AES passphrase
        # only with --no-rsa, which decrypt does not have: there --pass
        # did nothing, and --force-pass asked for the password it got.
        password = local_command_args.get('password')
        if local_command_args.get('stdin_pass'):
            try:
                password = sys.stdin.readline().replace("\n", "")
            except Exception:
                password = None
        if password:
            if subcommand == "encrypt":
                aes_pass = password
            elif subcommand == "decrypt":
                aes_pass = password
                key_pass = password
            else:
                key_pass = password

        algo = None
        if script_command[0] == "sign" \
        or script_command[0] == "verify":
            try:
                algo = self.get_user_sign_key_type(login_user)
            except Exception as e:
                msg = _("Error getting sign key type: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e

        if script_command[0] == "encrypt" \
        or script_command[0] == "decrypt":
            try:
                algo = self.get_user_enc_key_type(login_user)
            except Exception as e:
                msg = _("Error getting sign key type: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e

        script_options = []
        if algo:
            script_options = [ "--algo", algo]

        script_options += [ file1, file2 ]

        script_status, \
        script_stdout, \
        script_stderr, \
        script_pid = stuff.run_key_script(username=login_user,
                                        key_pass=key_pass,
                                        aes_pass=aes_pass,
                                        script_command=script_command,
                                        script_options=script_options)

        # Make sure script output is string.
        if isinstance(script_stdout, bytes):
            script_stdout = script_stdout.decode()
        if isinstance(script_stderr, bytes):
            script_stderr = script_stderr.decode()

        self.newline = False
        if script_status != 0:
            script_output = ""
            if script_stdout:
                script_output = script_stdout
            if script_stderr:
                script_output = f"{script_output}\n{script_stderr}"
            raise OTPmeException(script_output)

        return script_stdout

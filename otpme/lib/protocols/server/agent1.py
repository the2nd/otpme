# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time
import psutil
import signal

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import re
from otpme.lib import srp
from otpme.lib import sotp
from otpme.lib import json
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import locking
from otpme.lib import otpme_pass
from otpme.lib import multiprocessing
#from otpme.lib.encoding.base import encode
#from otpme.lib.encoding.base import decode
from otpme.lib.protocols import status_codes
from otpme.lib.offline_token import PRIVATE_KEY_ROLES
from otpme.lib.fuse import get_share_realm
from otpme.lib.fuse import remove_mount_dirs
from otpme.lib.classes.otpme_agent import mount_share
from otpme.lib.classes.otpme_agent import umount_share
from otpme.lib.protocols.request import decode_request
from otpme.lib.protocols.response import build_response

from otpme.lib.exceptions import *

REGISTER_BEFORE = []
REGISTER_AFTER = []
PROTOCOL_VERSION = "OTPme-agent-1.0"

# Commands that give an agent new state to keep. Refused while it shuts
# down, see OTPmeAgentP1.process().
AGENT_SHUTDOWN_REFUSED = [
                        "add_session",
                        "add_rsp",
                        "mount_shares",
                        "set_login_token",
                        "add_ssh_key_pass",
                        "add_private_key",
                        "add_acl",
                        ]

SESSION_LOCK_TYPE = "agent.session"

# How long send_command() waits for the agent before it asks whether the
# agent is still there, in seconds.
SEND_COMMAND_STEP = 1

# The PIV commands that use the private key, with the arguments they
# pass on to the agent and their defaults.
PIV_KEY_COMMAND_ARGS = {
            'piv_sign'              : {
                                    'data'      : None,
                                    'slot'      : 'AUTHENTICATION',
                                    'padding'   : 'pss',
                                    },
            'piv_decrypt'           : {
                                    'data'      : None,
                                    'slot'      : 'KEY_MANAGEMENT',
                                    'padding'   : 'oaep',
                                    },
            'piv_hpke_decrypt'      : {
                                    'data'      : None,
                                    'slot'      : 'KEY_MANAGEMENT',
                                    'info'      : None,
                                    },
            'piv_derive_password'   : {
                                    'challenge' : None,
                                    'slot'      : 'AUTHENTICATION',
                                    'length'    : 32,
                                    },
            'piv_csr'               : {
                                    'subject'       : None,
                                    'slot'          : 'AUTHENTICATION',
                                    'san_email'     : None,
                                    'key_usage'     : None,
                                    'ext_key_usage' : None,
                                    },
            }

def register():
    locking.register_lock_type(SESSION_LOCK_TYPE, module=__file__)
    config.register_otpme_protocol("agent", PROTOCOL_VERSION, server=True)

class OTPmeAgentP1(object):
    """ Class that implements OTPme-agent-1.0 """
    def __init__(self, client, peer_cert=None, logger=None, **handler_args):
        # Our name.
        self.name = "agent"
        # The protocol we support
        self.protocol = PROTOCOL_VERSION
        # Our peer.
        self.client = client
        # Indicates if connected client is authenticated.
        self.authorized = False

        if logger:
            self.logger = logger
        else:
            self.logger = config.logger

        # Will hold session of the requesting client (PID).
        self.session = {}
        self.ssh_agent_pid = None

        # Get communication handler to talk to agent main process.
        socket_comm_handler = handler_args['comm_handler']
        self.comm_handler = socket_comm_handler.get_child()

        # Add shared dict for session ID to PID mappings. A session ID is used
        # to "authorize" a user/PID to access a login session (e.g. get a SOTP)
        # and thus it should be kept (more or less) secret. When logged in via
        # the OTPme PAM module the session ID is added to the users environment
        # as a variable called "$OTPME_LOGIN_SESSION". This session ID is NOT
        # the same session ID used on the server side!
        self.session_ids = handler_args['session_ids']

        # Shared dict for sessions we hold.
        self.login_sessions = handler_args['login_sessions']

        # Set by the agent when it goes down (shared bool).
        self.agent_shutdown = handler_args.get('shutdown')

        # The agent process that answers send_command().
        self.agent_pid = handler_args.get('agent_pid')

        # Daemons the agent can proxy commands to.
        self.supported_daemons = [ 'mgmtd', 'authd', 'fsd' ]

        # Init some variables.
        self.session_id = None
        self.session_type = None
        self.login_user = None
        self.login_token = None
        self.login_pass_type = None
        self.offline_allowed = False
        self.realm = None
        self.site = None
        self.rsp = None
        self.srp = None
        self.slp = None
        self.tty = None
        self.display = None

    def init(self):
        """ Init protocol handler (e.g. load client infos). """
        # Get process infos from unix socket client.
        self.client_proc = re.sub('^socket://([^:]*):([^:]*):([^:]*):([^:]*)$', r'\1',
                                self.client)
        self.client_pid = re.sub('^socket://([^:]*):([^:]*):([^:]*):([^:]*)$', r'\2',
                                self.client)
        self.client_user = re.sub('^socket://([^:]*):([^:]*):([^:]*):([^:]*)$', r'\3',
                                self.client)

        # Set PID of users process that will be used as key to set/get
        # credentials.
        if self.client_proc == "otpme-tool":
            # If client process is otpme-tool we have to use the parent
            # PID (e.g. the users shell).
            self.login_pid = str(stuff.get_pid_parent(self.client_pid))
        else:
            # If client process is not otpme-tool this is probably a login
            # via PAM and we use the login process (e.g. login(1))
            self.login_pid = str(self.client_pid)
        # Set signal handler.
        signal.signal(signal.SIGTERM, self.signal_handler)
        signal.signal(signal.SIGINT, self.signal_handler)

    def signal_handler(self, _signal, frame):
        """ Handle signals """
        if _signal != 15:
            return
        multiprocessing.cleanup()
        os._exit(0)

    @property
    def ssh_key_pass(self):
        if not self.ssh_agent_pid:
            return
        try:
            agent_session = self.login_sessions[self.ssh_agent_pid]
        except KeyError:
            return
        try:
            ssh_key_pass = agent_session['ssh_key_pass']
        except KeyError:
            return
        return ssh_key_pass

    def acquire_session_lock(self, login_pid):
        session_lock = locking.acquire_lock(lock_type=SESSION_LOCK_TYPE,
                                            lock_id=login_pid)
        return session_lock

    def get_session_private_key(self, key_role, decrypted=False):
        """ A private key of this login session, if we have it.

        The unwrapped one only while it may be kept: key_cache_time of
        the user, which came with the session (add_rsp). The sweep in
        OTPmeAgent.run() drops it as well, but a key is not handed out
        on the word of a sweep that may be a second away -- here is
        where it would be given to somebody.
        """
        if not self.session:
            return
        if not decrypted:
            private_keys = self.session.get('private_keys') or {}
            return private_keys.get(key_role)
        cached_keys = self.session.get('cached_keys') or {}
        cached_key = cached_keys.get(key_role)
        if not cached_key:
            return
        key_cache_time = self.session.get('key_cache_time') or 0
        if key_cache_time:
            key_age = time.monotonic() - cached_key['cache_time']
            if key_age > key_cache_time:
                return
        return cached_key['private_key']

    def send_command(self, command, request, timeout=None):
        """ Send request to agent parent process.

        Waited for without a timeout before, and an agent process that
        was gone (killed, or ended without stopping its listener) left
        the handler waiting for good: found on host1, client processes
        of an agent two days old. There is no time to wait for that
        fits every command -- a PIV command waits for the PIN and a
        confirmation, a proxied command for a daemon -- so this waits
        in steps and asks after each whether the agent is still there.
        <timeout> is still the most it waits in all.
        """
        # Send request to parent process.
        self.comm_handler.send(recipient="conn_proxy",
                                command=command,
                                data=request,
                                timeout=timeout)
        # Receive response.
        deadline = None
        if timeout is not None:
            deadline = time.monotonic() + timeout
        while True:
            step = SEND_COMMAND_STEP
            if deadline is not None:
                step = min(step, max(deadline - time.monotonic(), 0))
            try:
                sender, command, response = self.comm_handler.recv(timeout=step)
                break
            except TimeoutReached:
                if deadline is not None and time.monotonic() >= deadline:
                    raise
                if self.agent_pid and not stuff.check_pid(self.agent_pid):
                    msg = _("otpme-agent is gone, no answer to: {command}")
                    msg = msg.format(command=command)
                    raise OTPmeException(msg) from None
        message = response['message']
        status_code = response['status_code']
        status = None
        if status_code == status_codes.OK:
            status = True
        if status_code == status_codes.ERR:
            status = False
        # Passed on as it is, build_response() takes a code as status.
        if status_code == status_codes.DAEMON_UNREACHABLE:
            status = status_code
        return status, message

    def check_ssh_agent_pid(self, pid, ssh_agent_pid):
        """ Check if PID is a child of agent PID. """
        try:
            proc = psutil.Process(int(pid))
            # Walk through all parent processes of PID and check
            # if one has a session.
            while True:
                # Stop if we found a session for the connecting PID.
                if str(proc.pid) == str(ssh_agent_pid):
                    return str(proc.pid)
                # Get next parent.
                # WORKAROUND: proc.parent changed from str to method
                #             between psutil versions.
                try:
                   proc = proc.parent()
                except Exception:
                   proc = proc.parent
                # Stop loop if we reached process tree's top.
                if proc is None:
                    break
        except Exception:
            pass

    def agent_is_shutting_down(self):
        """ Has the agent set its shutdown flag? A flag it closed already
        (mmap gone) means it is on its way out as well. """
        if self.agent_shutdown is None:
            return False
        try:
            return self.agent_shutdown.value
        except ValueError:
            return True

    def get_login_pid(self, pid):
        """ Check if a session exists for the given PID and return login PID. """
        try:
            proc = psutil.Process(int(pid))
            # Walk through all parent processes of PID and check
            # if one has a session.
            while True:
                # Stop if we found a session for the connecting PID.
                if str(proc.pid) in self.login_sessions:
                    return str(proc.pid)
                # Get next parent.
                # WORKAROUND: proc.parent changed from str to method
                #             between psutil versions.
                try:
                   proc = proc.parent()
                except Exception:
                   proc = proc.parent
                # Stop loop if we reached process tree's top.
                if proc is None:
                    break
        except Exception:
            pass

    def authorize_user(self, session, username, pid, command=None):
        """ Check if given username/PID is authorized to access session. """
        authorized = False
        # If the given PID runs as the same user as the PID that created the
        # session we grant access because there is no way to protect the RSP
        # from beeing stolen if the user has e.g. access to /proc/$PID/environ.
        if session['system_user'] == username:
            log_msg = _("PID {pid} authorized.", log=True)[1]
            log_msg = log_msg.format(pid=pid)
            self.logger.debug(log_msg)
            return True

        # Check session ACLs for the user of the connecting PID.
        try:
            user_acls = session['acls'][username]
        except Exception:
            user_acls = []

        if 'all' in user_acls:
            authorized = True

        if command is not None:
            if command in user_acls:
                authorized = True

        if authorized:
            log_msg = _("User {username} ({pid}) authorized by ACL.", log=True)[1]
            log_msg = log_msg.format(username=username, pid=pid)
            self.logger.debug(log_msg)
            return True

        return False

    def process(self, data):
        """ Handle agent commands. """
        # All valid commands.
        valid_commands = [
                            "get_proto",
                            "auth",
                            "status",
                            "login_info",
                            "add_session",
                            "del_session",
                            "get_sessions",
                            "get_session_id",
                            "add_ssh_key_pass",
                            "check_ssh_key_pass",
                            "get_ssh_key_pass",
                            "del_ssh_key_pass",
                            "add_private_key",
                            "get_private_key",
                            "del_private_key",
                            "add_rsp",
                            "add_acl",
                            "del_acl",
                            "piv_login",
                            "piv_check",
                            "piv_sign",
                            "piv_decrypt",
                            "piv_hpke_decrypt",
                            "piv_derive_password",
                            "piv_get_public_key",
                            "piv_csr",
                            "set_login_token",
                            "proxy_command",
                            "mount_shares",
                            "umount_shares",
                            "get_offline",
                            "get_realm",
                            "get_site",
                            "get_user",
                            "get_sotp",
                            "get_srp",
                            "get_slp",
                            "get_tty",
                            "set_display",
                            "get_display",
                            "reneg",
                            "ping",
                            #"debug_session",
                            "quit" ]
        # All valid acls.
        valid_acls = [
                        "all",
                        "add_acl",
                        "del_acl",
                        "del_session",
                        "get_sessions",
                        "get_session_id",
                        "add_ssh_key_pass",
                        "check_ssh_key_pass",
                        "get_ssh_key_pass",
                        "del_ssh_key_pass",
                        "add_private_key",
                        "get_private_key",
                        "del_private_key",
                        "add_rsp",
                        "piv_login",
                        "piv_check",
                        "piv_sign",
                        "piv_decrypt",
                        "piv_hpke_decrypt",
                        "piv_derive_password",
                        "piv_get_public_key",
                        "piv_csr",
                        "set_login_token",
                        "proxy_command",
                        "mount_shares",
                        "umount_shares",
                        "get_offline",
                        "get_sotp",
                        "get_srp",
                        "get_slp",
                        "get_tty",
                        "set_display",
                        "get_display",
                        "reneg",
                        ]

        command, command_args, binary_data = self.decode_request(data)

        # Check if we got a valid command.
        if command not in valid_commands:
            message = _("Unknown command: {command}\n")
            message = message.format(command=command)
            status = False
            return self.build_response(status, message)

        # An agent on its way down takes nothing new. It has logged its
        # sessions out and unmounted their shares already: a login right
        # after the logout got its session and its shares from it, and
        # the shares stayed mounted when it was gone (nobody knew them).
        # Refused, that login fails instead. PAM waits for the agent to
        # end on logout (close_session), so it does not come here.
        if command in AGENT_SHUTDOWN_REFUSED:
            if self.agent_is_shutting_down():
                message = _("otpme-agent is shutting down.")
                status = False
                return self.build_response(status, message)

        # Return protocol we support.
        if command == "get_proto":
            message = _("Using protocol: {protocol}")
            message = message.format(protocol=self.protocol)
            status = True
            return self.build_response(status, message)

        #log_msg = _("PID {pid} called command: {command}", log=True)[1]
        #log_msg = log_msg.format(pid=self.client_pid, command=command)
        #self.logger.debug(log_msg)

        # Check if the requesting process is allowed to access one of the
        # sessions we hold.
        if not self.authorized:
            # If we got the "auth" command check if the given session ID exists.
            if command == "auth":
                try:
                    session_id = command_args['login_session_id']
                except Exception:
                    message = "AGENT_INCOMPLETE_COMMAND"
                    status = False
                    return self.build_response(status, message)
                try:
                    self.login_pid = self.session_ids[session_id]
                except Exception:
                    message = _("Unknown session")
                    status = status_codes.UNKNOWN_LOGIN_SESSION
                    return self.build_response(status, message)
            else:
                # Without session ID from auth command we have to check if there
                # is a login session from one of the clients parent processes.
                x = self.get_login_pid(self.client_pid)
                if x:
                    self.login_pid = x

            # Try to get session for login PID.
            try:
                session = self.login_sessions[self.login_pid]
            except KeyError:
                session = None
            # If we found a session check if user is authorized to access it.
            if session:
                self.authorized = self.authorize_user(session=session,
                                                    command=command,
                                                    username=self.client_user,
                                                    pid=self.client_pid)

        # If access to SSH key pass is requested try to authorize by agent PID.
        if command == "get_ssh_key_pass":
            for login_pid in self.login_sessions.keys():
                session = self.login_sessions[login_pid]
                try:
                    ssh_agent_pid = session['ssh_agent_pid']
                except Exception:
                    continue
                if not self.check_ssh_agent_pid(self.client_pid, ssh_agent_pid):
                    continue
                self.authorized = True
                self.login_pid = login_pid
                log_msg = _("Granted access to SSH key passphrase by PID: {pid}", log=True)[1]
                log_msg = log_msg.format(pid=self.client_pid)
                self.logger.debug(log_msg)
                break

        # Set session.
        try:
            self.session = self.login_sessions[self.login_pid]
        except KeyError:
            pass

        # If client is authorized try to get session data.
        if self.authorized and self.session:
            try:
                self.session_id = self.session['session_id']
            except Exception:
                pass
            try:
                self.session_type = self.session['session_type']
            except Exception:
                pass
            try:
                self.login_user = self.session['login_user']
            except Exception:
                pass
            try:
                self.login_token = self.session['login_token']
            except Exception:
                pass
            try:
                self.login_token_type = self.session['login_token_type']
            except Exception:
                pass
            try:
                self.login_pass_type = self.session['login_pass_type']
            except Exception:
                pass
            try:
                self.ssh_agent_pid = self.session['ssh_agent_pid']
            except Exception:
                pass
            try:
                self.realm = self.session['realm']
            except Exception:
                pass
            try:
                self.site = self.session['site']
            except Exception:
                pass
            try:
                self.tty = self.session['tty']
            except Exception:
                pass
            try:
                self.display = self.session['display']
            except Exception:
                pass
            try:
                self.rsp = self.session['server_sessions'][self.realm][self.site]['rsp']
            except Exception:
                pass
            try:
                self.srp = self.session['server_sessions'][self.realm][self.site]['srp']
            except Exception:
                pass
            try:
                self.slp = self.session['server_sessions'][self.realm][self.site]['slp']
            except Exception:
                pass
            try:
                self.offline_allowed = self.session['server_sessions'][self.realm][self.site]['offline']
            except Exception:
                pass

        if command == "add_session":
            if self.rsp:
                message = _("Already logged in as user: {user}")
                message = message.format(user=self.login_user)
                status = False
            elif self.session_id and self.login_user:
                message = _("Session for this PID already exists: {user}")
                message = message.format(user=self.login_user)
                status = False
            else:
                try:
                    self.login_user = command_args['username']
                except Exception:
                    message = "AGENT_INCOMPLETE_COMMAND"
                    status = False

                try:
                    self.session_id = command_args['session_id']
                except Exception:
                    pass

                try:
                    self.tty = command_args['tty']
                except Exception:
                    self.tty = None

                try:
                    self.display = command_args['display']
                except Exception:
                    self.display = None

                if self.login_user:
                    log_msg = _("Adding session for user '{user}' (PID: {pid}).", log=True)[1]
                    log_msg = log_msg.format(user=self.login_user, pid=self.login_pid)
                    self.logger.info(log_msg)
                    # If we got a session ID get login PID from it.
                    if self.session_id:
                        login_pid = self.session_id.split(":")[0]
                        if stuff.check_pid(login_pid):
                            self.login_pid = login_pid
                        else:
                            log_msg = _("Login PID from given session ID does not exist: {pid}", log=True)[1]
                            log_msg = log_msg.format(pid=login_pid)
                            self.logger.warning(log_msg)
                    else:
                        self.session_id = f"{self.login_pid}:{stuff.gen_secret()}"
                    # Lock the session.
                    session_lock = self.acquire_session_lock(self.session_id)
                    try:
                        self.session_ids[self.session_id] = self.login_pid
                        self.session = {}
                        self.session['session_type'] = "realm_login"
                        self.session['system_user'] = self.client_user
                        self.session['login_user'] = self.login_user
                        self.session['session_id'] = self.session_id
                        self.session['display'] = self.display
                        self.session['tty'] = self.tty
                        self.login_sessions[self.login_pid] = self.session
                    finally:
                        session_lock.release_lock()
                    # Send command to agent parent process.
                    add_request = {
                                'login_pid' : self.login_pid,
                                'realm'     : self.realm,
                                'site'      : self.site,
                                'daemon'    : 'agent',
                                }
                    try:
                        self.send_command(command="add_session",
                                        request=add_request)
                        message = _("Added session: {session_id}")
                        message = message.format(session_id=self.session_id)
                        status = True
                    except Exception as e:
                        message = str(e)
                        status = False

        elif command == "mount_shares":
            status = True
            login_user = self.login_sessions[self.login_pid]['login_user']
            try:
                shares = command_args['shares']
            except KeyError:
                message = "Missing shares"
                status = False
            if status:
                messages = []
                new_mounts = {}
                for share_id in shares:
                    share_name = shares[share_id]['name']
                    share_site = shares[share_id]['site']
                    share_realm = get_share_realm(shares[share_id])
                    share_nodes = shares[share_id]['nodes']
                    share_encrypted = shares[share_id]['encrypted']
                    share_sotp_signing = shares[share_id]['sotp_signing']
                    try:
                        share_mount_timeout = shares[share_id]['mount_timeout']
                    except KeyError:
                        share_mount_timeout = None
                    try:
                        mount_share(username=login_user,
                                    share_id=share_id,
                                    share_realm=share_realm,
                                    share_site=share_site,
                                    share_name=share_name,
                                    share_nodes=share_nodes,
                                    encrypted=share_encrypted,
                                    sotp_signing=share_sotp_signing,
                                    mount_timeout=share_mount_timeout,
                                    session_id=self.session_id,
                                    logger=self.logger)
                    except Exception as e:
                        log_msg = _("Failed to mount share: {share_id}: {error}", log=True)[1]
                        log_msg = log_msg.format(share_id=share_id, error=e)
                        self.logger.info(log_msg)
                        messages.append(str(e))
                        config.raise_exception()
                        continue
                    new_mounts[share_id] = shares[share_id]
                try:
                    mounted_shares = self.session['mounted_shares']
                except KeyError:
                    mounted_shares = {}
                for share_id in new_mounts:
                    mounted_shares[share_id] = new_mounts[share_id]
                self.session['mounted_shares'] = mounted_shares
                session_lock = self.acquire_session_lock(self.session_id)
                try:
                    self.login_sessions[self.login_pid] = self.session
                finally:
                    session_lock.release_lock()
                msg, log_msg = _("Shares mounted: {mounts}", log=True)
                msg = msg.format(mounts=list(new_mounts.keys()))
                log_msg = log_msg.format(mounts=list(new_mounts.keys()))
                self.logger.info(log_msg)
                messages.append(msg)
                message = "\n".join(messages)

        elif command == "umount_shares":
            status = True
            login_user = self.login_sessions[self.login_pid]['login_user']
            try:
                shares = self.session['mounted_shares']
            except KeyError:
                shares = {}
            if not shares:
                message = _("No shares mounted.")
            try:
                umount_shares = command_args['shares']
            except KeyError:
                umount_shares = []
            if shares:
                messages = []
                mountpoints = []
                umounted_shares = []
                for share_id in shares:
                    if umount_shares and share_id not in umount_shares:
                        continue
                    share_site = shares[share_id]['site']
                    share_name = shares[share_id]['name']
                    share_realm = get_share_realm(shares[share_id])
                    try:
                        mount_point = umount_share(username=login_user,
                                                share_realm=share_realm,
                                                share_site=share_site,
                                                share_name=share_name,
                                                logger=self.logger)
                    except Exception as e:
                        log_msg = _("Failed to mount share: {share_id}: {error}", log=True)[1]
                        log_msg = log_msg.format(share_id=share_id, error=e)
                        self.logger.info(log_msg)
                        messages.append(str(e))
                        config.raise_exception()
                        continue
                    umounted_shares.append(share_id)
                    mountpoints.append(mount_point)
                # Remove mountpoints etc.
                if len(umounted_shares) == len(shares):
                    remove_mount_dirs(mountpoints)
                for share_id in umounted_shares:
                    try:
                        shares.pop(share_id)
                    except KeyError:
                        pass
                self.session['mounted_shares'] = shares
                session_lock = self.acquire_session_lock(self.session_id)
                try:
                    self.login_sessions[self.login_pid] = self.session
                finally:
                    session_lock.release_lock()
                msg = _("Shares unmounted: {shares}")
                msg = msg.format(shares=umounted_shares)
                messages.append(msg)
                message = "\n".join(messages)

        elif command == "debug_session":
            try:
                debug_session = command_args['debug_session']
            except Exception:
                debug_session = None

            if debug_session:
                try:
                    self.login_pid = debug_session
                    self.session = self.login_sessions[self.login_pid]
                    self.authorized = True
                    message = str(self.session)
                    status = True
                except Exception:
                    message = _("Unknown session")
                    status = False
            else:
                message = " ".join(list(dict(self.login_sessions)))
                status = True


        elif command == "auth":
            if self.authorized:
                message = _("Authorized to access login session: {user}")
                message = message.format(user=self.login_user)
                status = True
            else:
                message = _("Access denied.")
                status = False

        elif command == "get_tty":
            if self.tty:
                message = self.tty
                status = True
            else:
                message = "no TTY set"
                status = False

        elif command == "set_display":
            try:
                display = command_args['display']
            except Exception:
                display = None
            self.display = display
            self.session['display'] = self.display
            self.login_sessions[self.login_pid] = self.session
            message = "DISPLAY set"
            status = True

        elif command == "get_display":
            if self.display:
                message = self.display
                status = True
            else:
                message = "no DISPLAY set"
                status = False

        elif command == "quit":
            message = _("Bye bye...")
            raise ClientQuit(message)

        elif command == "ping":
            message = "pong"
            status = True

        elif command == "check_ssh_key_pass":
            if self.ssh_key_pass:
                message = "SSH key passphrase is set"
                status = True
            else:
                message = "No SSH key passphrase set"
                status = False

        elif command == "status":
            if self.rsp:
                if self.login_token:
                    message = _("Logged in with token: {token} type: {token_type} pass_type: {pass_type}")
                    message = message.format(token=self.login_token,
                                            token_type=self.login_token_type,
                                            pass_type=self.login_pass_type)
                    status = True
                else:
                    message = _("Logged in as user: {user}")
                    message = message.format(user=self.login_user)
                    status = True
            else:
                if self.login_token:
                    message = _("Logged in (offline) with token: {token} type: {token_type} pass_type: {pass_type}")
                    message = message.format(token=self.login_token,
                                            token_type=self.login_token_type,
                                            pass_type=self.login_pass_type)
                    status = True
                else:
                    message = _("Not logged in")
                    status = status_codes.NOT_FOUND

        elif command == "login_info":
            # What status says, for a program to read: the status line
            # is translated, so it is no way to get the token from.
            if self.login_token:
                message = {
                        'token'         : self.login_token,
                        'token_type'    : self.login_token_type,
                        'pass_type'     : self.login_pass_type,
                        'offline'       : not bool(self.rsp),
                        }
                status = True
            else:
                message = _("Not logged in")
                status = status_codes.NOT_FOUND


        elif not self.authorized:
            message = _("Not logged in")
            status = status_codes.NOT_FOUND
            if command != "get_user" and command != "del_session":
                log_msg = _("Command '{command}' denied: process={proc}({pid}) user={user}", log=True)[1]
                log_msg = log_msg.format(command=command,
                                        proc=self.client_proc,
                                        pid=self.client_pid,
                                        user=self.client_user)
                self.logger.warning(log_msg)

        elif command == "get_session_id":
            message = self.session_id
            status = True

        elif command == "get_sessions":
            login_sessions = {}
            for login_pid in dict(self.login_sessions):
                login_session = dict(self.login_sessions[login_pid])

                authorized = self.authorize_user(session=login_session,
                                                username=self.client_user,
                                                pid=self.client_pid)
                if not authorized:
                    continue

                try:
                    server_sessions = login_session['server_sessions']
                except Exception:
                    server_sessions = []

                # Remove session attributes based on access permissions.
                for realm in server_sessions:
                    for site in server_sessions[realm]:
                        session = server_sessions[realm][site]
                        for x in dict(session):
                            if x == "rsp":
                                try:
                                    session.pop(x)
                                except Exception:
                                    pass
                                continue
                            if x == "srp":
                                check_cmd = "get_srp"
                            elif x == "slp":
                                check_cmd = "get_slp"
                            else:
                                continue

                            authorized = self.authorize_user(session=login_session,
                                                            command=check_cmd,
                                                            username=self.client_user,
                                                            pid=self.client_pid)
                            if authorized:
                                continue
                            # Remove attribute access was denied to.
                            try:
                                session.pop(x)
                            except Exception:
                                pass

                # Update server sessions.
                login_session['server_sessions'] = server_sessions
                # Add login session.
                login_sessions[login_pid] = login_session

            # Encode session list.
            message = json.encode(login_sessions, encoding="base64")
            status = True


        elif command == "get_realm":
            message = self.realm
            status = True


        elif command == "get_site":
            message = self.site
            status = True


        elif command == "get_user":
            message = self.login_user
            status = True


        elif command == "set_login_token":
            try:
                self.login_token = command_args['login_token']
            except Exception:
                message = "AGENT_INCOMPLETE_COMMAND"
                status = False

            try:
                self.login_token_type = command_args['login_token_type']
            except Exception:
                message = "AGENT_INCOMPLETE_COMMAND"
                status = False

            try:
                self.login_pass_type = command_args['login_pass_type']
            except Exception:
                message = "AGENT_INCOMPLETE_COMMAND"
                status = False

            try:
                self.token_owns_keys = command_args['token_owns_keys']
            except Exception:
                message = "AGENT_INCOMPLETE_COMMAND"
                status = False

            if self.login_token:
                log_msg = _("Setting login token for user '{user}' (PID: {pid}).", log=True)[1]
                log_msg = log_msg.format(user=self.login_user, pid=self.login_pid)
                self.logger.info(log_msg)
                session_lock = self.acquire_session_lock(self.session_id)
                try:
                    self.session['login_token'] = self.login_token
                    self.session['login_token_type'] = self.login_token_type
                    self.session['login_pass_type'] = self.login_pass_type
                    self.session['token_owns_keys'] = self.token_owns_keys
                    self.login_sessions[self.login_pid] = self.session
                finally:
                    session_lock.release_lock()
                message = "login token successfully set"
                status = True


        elif command == "add_ssh_key_pass":
            if self.ssh_key_pass:
                message = "SSH key passphrase already set"
                status = False
            else:
                try:
                    self.ssh_agent_pid = command_args['ssh_agent_pid']
                    ssh_key_pass = command_args['ssh_key_pass']
                    status = True
                except Exception:
                    message = "AGENT_INCOMPLETE_COMMAND"
                    status = False

                if not ssh_key_pass:
                    status = False
                    message = "Got empty ssh key pass."
                if status and self.ssh_agent_pid:
                    try:
                        ssh_agent_proc = psutil.Process(int(self.ssh_agent_pid))
                    except Exception:
                        ssh_agent_proc = None

                    if ssh_agent_proc:
                        log_msg = _("Adding SSH key passphrase for user '{user}' (PID: {pid}).", log=True)[1]
                        log_msg = log_msg.format(user=self.login_user, pid=self.ssh_agent_pid)
                        self.logger.info(log_msg)
                        # Add new session for the given ssh-agent PID.
                        session_lock = self.acquire_session_lock(self.session_id)
                        try:
                            system_user = ssh_agent_proc.username()
                            agent_session = {}
                            agent_session['session_type'] = "ssh_key_pass"
                            agent_session['system_user'] = system_user
                            agent_session['login_user'] = self.login_user
                            agent_session['ssh_key_pass'] = ssh_key_pass
                            self.login_sessions[self.ssh_agent_pid] = agent_session
                            # Add ssh_agent_pid to this session.
                            self.session['ssh_agent_pid'] = self.ssh_agent_pid
                            self.login_sessions[self.login_pid] = self.session
                        finally:
                            session_lock.release_lock()
                        message = "Added SSH key passphrase"
                        status = True
                    else:
                        message = _("PID {pid} not running")
                        message = message.format(pid=self.ssh_agent_pid)
                        status = False


        elif command == "get_ssh_key_pass":
            if self.ssh_key_pass:
                message = _("username: {user} ssh_key_pass: {key_pass}")
                message = message.format(user=self.login_user, key_pass=self.ssh_key_pass)
                status = True
            else:
                message = "No SSH key passphrase set"
                status = False
                log_msg = message
                self.logger.debug(log_msg)


        elif command == "del_ssh_key_pass":
            message = "No SSH key passphrase set"
            status = False
            if self.ssh_agent_pid:
                log_msg = _("Removing SSH key passphrase for user '{user}' (PID: {pid}).", log=True)[1]
                log_msg = log_msg.format(user=self.login_user, pid=self.ssh_agent_pid)
                self.logger.info(log_msg)
                session_lock = self.acquire_session_lock(self.session_id)
                try:
                    self.login_sessions.pop(self.ssh_agent_pid)
                    message = "SSH key passphrase removed"
                    status = True
                except Exception:
                    pass
                finally:
                    session_lock.release_lock()

        elif command == "add_private_key":
            # A private key of the user, for the key script. Two kinds:
            # the one the login brought, which is wrapped with the users
            # key password, and the one the key script puts back once it
            # has unwrapped it. The second is what saves the password
            # prompt on every call, and it is the one with a lifetime.
            key_role = command_args.get('key_role')
            private_key = command_args.get('private_key')
            decrypted = command_args.get('decrypted', False)
            if key_role not in PRIVATE_KEY_ROLES:
                message = _("Unknown key role: {key_role}")
                message = message.format(key_role=key_role)
                status = False
            elif not private_key:
                message = "Got empty private key."
                status = False
            elif not self.session:
                message = "No login session."
                status = False
            else:
                session_lock = self.acquire_session_lock(self.session_id)
                try:
                    session = self.login_sessions[self.login_pid]
                    # A copy and back, because what we hold is shared
                    # between processes and changing it in place does
                    # not reach them (multiprocessing.get_dict()).
                    if decrypted:
                        cached_keys = dict(session.get('cached_keys') or {})
                        cached_keys[key_role] = {
                                        'private_key'   : private_key,
                                        'cache_time'    : time.monotonic(),
                                        }
                        session['cached_keys'] = cached_keys
                    else:
                        private_keys = dict(session.get('private_keys') or {})
                        private_keys[key_role] = private_key
                        session['private_keys'] = private_keys
                    self.login_sessions[self.login_pid] = session
                    self.session = session
                except KeyError:
                    message = "No login session."
                    status = False
                else:
                    log_msg = _("Added {key_role} private key for user '{user}'.", log=True)[1]
                    log_msg = log_msg.format(key_role=key_role, user=self.login_user)
                    self.logger.debug(log_msg)
                    message = "Added private key"
                    status = True
                finally:
                    session_lock.release_lock()

        elif command == "get_private_key":
            key_role = command_args.get('key_role')
            decrypted = command_args.get('decrypted', False)
            if key_role not in PRIVATE_KEY_ROLES:
                message = _("Unknown key role: {key_role}")
                message = message.format(key_role=key_role)
                status = False
            else:
                private_key = self.get_session_private_key(key_role,
                                                        decrypted=decrypted)
                if private_key:
                    message = private_key
                    status = True
                else:
                    message = "No private key"
                    status = False

        elif command == "del_private_key":
            # Both kinds at once: they are the same key, and a caller
            # that wants one of them gone wants the other gone too.
            key_role = command_args.get('key_role')
            if key_role not in PRIVATE_KEY_ROLES:
                message = _("Unknown key role: {key_role}")
                message = message.format(key_role=key_role)
                status = False
            elif not self.session:
                message = "No login session."
                status = False
            else:
                session_lock = self.acquire_session_lock(self.session_id)
                try:
                    session = self.login_sessions[self.login_pid]
                    for x_key in ("private_keys", "cached_keys"):
                        x_keys = dict(session.get(x_key) or {})
                        x_keys.pop(key_role, None)
                        session[x_key] = x_keys
                    self.login_sessions[self.login_pid] = session
                    self.session = session
                except KeyError:
                    message = "No login session."
                    status = False
                else:
                    message = "Private key removed"
                    status = True
                finally:
                    session_lock.release_lock()

        elif command == "add_rsp":
            status = True
            try:
                realm = command_args['realm']
            except Exception:
                realm = None
                message = "AGENT_INCOMPLETE_COMMAND"
                status = False
            try:
                site = command_args['site']
            except Exception:
                site = None
                message = "AGENT_INCOMPLETE_COMMAND"
                status = False
            try:
                rsp = command_args['rsp']
            except Exception:
                message = "AGENT_INCOMPLETE_COMMAND"
                status = False
            try:
                slp = command_args['slp']
            except Exception:
                message = "AGENT_INCOMPLETE_COMMAND"
                status = False
            try:
                login_time = float(command_args['login_time'])
            except Exception:
                message = "AGENT_INCOMPLETE_COMMAND"
                status = False
            try:
                session_uuid = command_args['session_uuid']
            except Exception:
                message = "AGENT_INCOMPLETE_COMMAND"
                status = False
            try:
                session_timeout = int(command_args['timeout'])
            except Exception:
                message = "AGENT_INCOMPLETE_COMMAND"
                status = False
            try:
                session_unused_timeout = int(command_args['unused_timeout'])
            except Exception:
                message = "AGENT_INCOMPLETE_COMMAND"
                status = False
            try:
                offline = command_args['offline']
            except Exception:
                offline = False
            try:
                session_key = command_args['session_key']
            except Exception:
                status = False
                message = "Missing session key."
            try:
                key_cache_time = command_args['key_cache_time']
            except Exception:
                status = False
                message = "Missing key cache time."

            if status:
                if realm == self.realm and site == self.site:
                    if self.rsp:
                        message = "RSP already set"
                        status = False
            if status:
                log_msg = _("Adding RSP for user '{user}@{realm}/{site}' (PID: {pid}).", log=True)[1]
                log_msg = log_msg.format(user=self.login_user,
                                        realm=realm,
                                        site=site,
                                        pid=self.login_pid)
                self.logger.info(log_msg)

                # Make sure server session exists in dict.
                if 'server_sessions' not in self.session:
                    self.session['server_sessions'] = {}
                server_sessions = self.session['server_sessions']
                if realm not in server_sessions:
                    server_sessions[realm] = {}
                if site not in server_sessions[realm]:
                    server_sessions[realm][site] = {}

                # Get server session.
                session = server_sessions[realm][site]

                # Add RSP.
                session['rsp'] = rsp
                # Gen SRP.
                rsp_hash = otpme_pass.gen_one_iter_hash(self.login_user, rsp)
                _srp = srp.gen(rsp_hash)
                session['srp'] = _srp
                # Gen SLP.
                session['slp'] = slp
                # Add login time.
                session['login_time'] = login_time
                # For sessions with offline flag set no logout command
                # will be sent to the server on agent shutdown etc. to
                # allow re-use of the session after a reboot.
                session['offline'] = offline
                # Set reneg stuff.
                session['reneg'] = False
                session['next_reneg'] = None
                session['next_retry'] = None
                session['last_reneg'] = time.time()
                session['last_failed_reneg'] = None
                # Set server session timeout stuff.
                session['session_uuid'] = session_uuid
                session['session_timeout'] = session_timeout
                session['session_unused_timeout'] = session_unused_timeout
                # Add realm/site.
                self.session['realm'] = realm
                self.session['site'] = site
                # Add session public key.
                self.session['session_key'] = session_key
                # Private key (yubikey piv) cache time.
                self.session['key_cache_time'] = key_cache_time
                # Update login session.
                session_lock = self.acquire_session_lock(self.session_id)
                try:
                    self.login_sessions[self.login_pid] = self.session
                except Exception:
                    pass
                finally:
                    session_lock.release_lock()
                # Send command to agent parent process.
                add_request = {
                            'login_pid' : self.login_pid,
                            'realm'     : realm,
                            'site'      : site,
                            'daemon'    : 'agent',
                            }
                try:
                    self.send_command(command="add_rsp", request=add_request)
                    message = "Added RSP"
                    status = True
                except Exception as e:
                    message = str(e)
                    status = False
                    log_msg = _("Failed to add RSP: {error}", log=True)[1]
                    log_msg = log_msg.format(error=e)
                    self.logger.warning(log_msg)

        elif command == "add_acl":
            try:
                username = command_args['username']
                acl = command_args['acl']
            except Exception:
                message = "AGENT_INCOMPLETE_COMMAND"
                status = False

            if acl in valid_acls:
                try:
                    self.session['acls']
                except Exception:
                    self.session['acls'] = {}

                try:
                    self.session['acls'][username]
                except Exception:
                    self.session['acls'][username] = []

                user_acls = self.session['acls'][username]

                if acl in user_acls:
                    message = "ACL exists"
                    status = False
                else:
                    log_msg = _("Adding ACL for user session '{user}' (PID: {pid}).", log=True)[1]
                    log_msg = log_msg.format(user=self.login_user, pid=self.login_pid)
                    self.logger.info(log_msg)
                    user_acls.append(acl)
                    self.session['acls'][username] = user_acls
                    session_lock = self.acquire_session_lock(self.session_id)
                    try:
                        self.login_sessions[self.login_pid] = self.session
                    except Exception:
                        pass
                    finally:
                        session_lock.release_lock()
                    message = "Added ACL"
                    status = True
            else:
                message = "Invalid ACL"
                status = False


        elif command == "del_acl":
            try:
                username = command_args['username']
                acl = command_args['acl']
            except Exception:
                message = "AGENT_INCOMPLETE_COMMAND"
                status = False

            if acl in valid_acls:
                try:
                    self.session['acls']
                except Exception:
                    self.session['acls'] = {}

                try:
                    self.session['acls'][username]
                except Exception:
                    self.session['acls'][username] = []

                user_acls = self.session['acls'][username]

                if acl in user_acls:
                    log_msg = _("Removing ACL for user session '{user}' (PID: {pid}).", log=True)[1]
                    log_msg = log_msg.format(user=self.login_user, pid=self.login_pid)
                    self.logger.info(log_msg)
                    try:
                        user_acls.remove(acl)
                    except Exception:
                        pass
                    self.session['acls'][username] = user_acls
                    session_lock = self.acquire_session_lock(self.session_id)
                    try:
                        self.login_sessions[self.login_pid] = self.session
                    except Exception:
                        pass
                    finally:
                        session_lock.release_lock()
                    message = "Deleted ACL"
                    status = True
                else:
                    message = "ACL does not exist"
                    status = False
            else:
                message = "Invalid ACL"
                status = False


        elif command == "del_session":
            if self.rsp:
                log_msg = _("Received request to delete user session for '{user}'.", log=True)[1]
                log_msg = log_msg.format(user=self.login_user)
                self.logger.info(log_msg)
                del_request = {
                            'login_pid' : self.login_pid,
                            'realm'     : self.realm,
                            'site'      : self.site,
                            'daemon'    : 'agent',
                            }
                # Send command to agent parent process.
                try:
                    status, message = self.send_command(command="del_session",
                                                        request=del_request)
                except Exception as e:
                    message = str(e)
                    status = False
            else:
                log_msg = _("Removing empty session ({pid}) for user '{user}'.", log=True)[1]
                log_msg = log_msg.format(pid=self.login_pid, user=self.login_user)
                self.logger.info(log_msg)
                session_lock = self.acquire_session_lock(self.session_id)
                try:
                    try:
                        self.session_ids.pop(self.session_id)
                    except Exception:
                        pass
                    try:
                        self.login_sessions.pop(self.login_pid)
                    except Exception:
                        pass
                finally:
                    session_lock.release_lock()
                message = _("Empty session removed.")
                status = True

            # Reset variables for this connection.
            self.session = {}
            self.session_id = None
            self.session_type = None
            self.login_user = None
            self.login_token = None
            self.login_pass_type = None
            self.offline_allowed = False
            self.realm = None
            self.site = None
            self.rsp = None
            self.srp = None
            self.slp = None
            self.tty = None
            self.display = None


        elif not self.rsp:
            message = "No RSP set"
            status = False

        elif command == "proxy_command":
            status = True
            try:
                realm = command_args['realm']
                site = command_args['site']
                daemon = command_args['daemon']
                proxy_request = command_args['proxy_request']
            except Exception:
                daemon = None
                message = "Invalid syntax"
                status = False

            if not daemon in self.supported_daemons:
                message = _("Unknown daemon: {daemon}")
                message = message.format(daemon=daemon)
                status = False
                daemon = None

            if status:
                agent_request = {
                            #'command'           : 'proxy_command',
                            'login_pid'         : self.login_pid,
                            'realm'             : realm,
                            'site'              : site,
                            'daemon'            : daemon,
                            'proxy_request'     : proxy_request,
                            }
                # Send command to agent parent process.
                try:
                    status, message = self.send_command(command="proxy_command",
                                                        request=agent_request)
                except Exception as e:
                    message = str(e)
                    status = False

        #elif command == "get_rsp":
        #    if self.rsp:
        #       message = f"username: {self.login_user} rsp: {self.rsp}"
        #       status = True
        #    else:
        #       message = "no RSP set"
        #       status = False

        elif command == "get_srp":
            if self.srp:
                message = _("username: {user} srp: {srp}")
                message = message.format(user=self.login_user, srp=self.srp)
                status = True
            else:
                message = _("No SRP set.")
                status = False


        elif command == "get_sotp":
            try:
                site = command_args['site']
            except KeyError:
                site = None
            try:
                share = command_args['share']
            except KeyError:
                share = None
            realm = self.realm
            share_error = None
            if share:
                # A share ID names the realm and the site of the share, so
                # a caller asking for a share does not name them again. And
                # a share of another realm needs the RSP of that realm, not
                # the one of ours.
                try:
                    realm, site, share_name = stuff.split_share_id(share)
                except Exception:
                    share_error = _("Invalid share ID: {share}")
                    share_error = share_error.format(share=share)
            if share_error:
                message = share_error
                status = False
            else:
                # Why the login to the site failed, which says more than
                # that there is no session there.
                login_error = None
                if site:
                    try:
                        rsp = self.session['server_sessions'][realm][site]['rsp']
                    except Exception:
                        # If no RSP exists for this site, try login to the site.
                        login_request = {
                                    'login_pid' : self.login_pid,
                                    'realm'     : realm,
                                    'site'      : site,
                                    'daemon'    : 'agent',
                                    }
                        try:
                            self.send_command(command="login_user",
                                            request=login_request)
                        except Exception as e:
                            login_error = str(e)
                        # Re-load session.
                        try:
                            self.session = self.login_sessions[self.login_pid]
                        except KeyError:
                            pass
                        # Try to get RSP.
                        try:
                            rsp = self.session['server_sessions'][realm][site]['rsp']
                        except Exception:
                            rsp = None
                else:
                    rsp = self.rsp
                if rsp:
                    rsp_hash = otpme_pass.gen_one_iter_hash(self.login_user, rsp)
                    otp = sotp.gen(password_hash=rsp_hash, share=share)
                    message = {'username':self.login_user, 'sotp':otp}
                    status = True
                elif login_error:
                    message = _("Login to site {site} failed: {error}")
                    message = message.format(site=site, error=login_error)
                    status = False
                else:
                    message = _("No server session.")
                    status = False

        elif command == "get_slp":
            if self.slp:
                message = _("username: {user} slp: {slp}")
                message = message.format(user=self.login_user, slp=self.slp)
                status = True
            else:
                message = _("No SLP set.")
                status = False

        elif command == "get_offline":
            status = self.offline_allowed
            if status:
                message = _("Offline allowed.")
            else:
                message = _("Offline not allowed.")


        elif command == "reneg":
            try:
                realm = command_args['realm']
                site = command_args['site']
            except Exception:
                realm = self.realm
                site = self.site

            reneg_request = {
                        'login_pid' : self.login_pid,
                        'realm'     : realm,
                        'site'      : site,
                        'daemon'    : 'agent',
                        #'command'   : 'reneg',
                        }
            # Send command to agent parent process.
            try:
                status, message = self.send_command(command="reneg",
                                                request=reneg_request)
            except Exception as e:
                message = str(e)
                status = False

        elif command == "piv_login":
            try:
                pin = command_args['pin']
            except KeyError:
                status = False
                message = _("Request missing PIN.")
            else:
                piv_request = {
                            'pin'       : pin,
                            'daemon'    : 'agent',
                            'login_pid' : self.login_pid,
                            }
                # Send command to agent parent process.
                try:
                    status, message = self.send_command(command="piv_login",
                                                    request=piv_request)
                except Exception as e:
                    message = str(e)
                    status = False

        elif command == "piv_check":
            piv_request = {
                        'daemon'    : 'agent',
                        'login_pid' : self.login_pid,
                        }
            try:
                status, message = self.send_command(command="piv_check",
                                                request=piv_request)
            except Exception as e:
                message = str(e)
                status = False

        elif command in PIV_KEY_COMMAND_ARGS:
            # The ones that use the private key, and are confirmed.
            # <reason> is what the caller says it is for, shown with
            # the question.
            piv_request = {
                        'daemon'    : 'agent',
                        'login_pid' : self.login_pid,
                        'reason'    : command_args.get('reason'),
                        }
            for x_arg, x_default in PIV_KEY_COMMAND_ARGS[command].items():
                piv_request[x_arg] = command_args.get(x_arg, x_default)
            try:
                status, message = self.send_command(command=command,
                                                request=piv_request)
            except Exception as e:
                message = str(e)
                status = False

        elif command == "piv_get_public_key":
            piv_request = {
                        'slot'      : command_args.get('slot', 'AUTHENTICATION'),
                        'daemon'    : 'agent',
                        'login_pid' : self.login_pid,
                        }
            try:
                status, message = self.send_command(command="piv_get_public_key",
                                                request=piv_request)
            except Exception as e:
                message = str(e)
                status = False

        return self.build_response(status, message)

    def build_response(self, status, message):
        """ Build response. """
        # Build response.
        response = build_response(status, message)
        return response

    def decode_request(self, *args, **kwargs):
        return decode_request(*args, **kwargs)

    def cleanup(self):
        """ Is called on client disconnect. """
        # Close and remove IPC queue.
        self.comm_handler.unlink()

    def close(self):
        pass

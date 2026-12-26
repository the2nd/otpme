# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import oid
from otpme.lib import json
from otpme.lib import cache
from otpme.lib import stuff
from otpme.lib import config
#from otpme.lib import locking
from otpme.lib import backend
from otpme.lib import multiprocessing
from otpme.lib import share_change_alarm
from otpme.lib.protocols import status_codes
from otpme.lib.protocols.otpme_server import OTPmeServer1
from otpme.lib.daemon.clusterd import cluster_radius_reload

from otpme.lib.exceptions import *

logger = config.logger

REGISTER_BEFORE = []
REGISTER_AFTER = ['otpme.lib.protocols.otpme_server']
PROTOCOL_VERSION = "OTPme-host-1.0"

#valid_agent_lock_types = [
#                        'agent.connection',
#                        ]

def register():
    config.register_otpme_protocol("hostd", PROTOCOL_VERSION, server=True)

class OTPmeHostP1(OTPmeServer1):
    """ Class that implements OTPme-host-1.0. """
    def __init__(self, **kwargs):
        # Our name.
        self.name = "hostd"
        # The protocol we support.
        self.protocol = PROTOCOL_VERSION
        # Indicates parent class that we need no authentication.
        self.require_auth = None
        self.require_preauth = False
        # FIXME: Currently hostd only uses unix sockets so there is no
        #        encryption involved.
        self.require_client_cert = False
        # Allow on disabled hosts (e.g. for otpme-tool sync).
        self.check_peer_disabled = False
        # Communication with hostd is only done via unix sockets.
        self.encrypt_session = False
        self.require_master_node = False
        self.require_cluster_status = False
        # Call parent class init.
        OTPmeServer1.__init__(self, **kwargs)

    def _pre_init(self, *args, **kwargs):
        """ Init protocol handler. """
        # Our PID.
        self.pid = os.getpid()
        # Do atfork stuff.
        multiprocessing.atfork(quiet=True)

    def get_password_score(self, password, policy_name=None):
        """ Get password strength score via policy. """
        # Try to get policy object.
        if policy_name:
            result = backend.search(object_type="policy",
                                    attribute="name",
                                    value=policy_name,
                                    return_type="instance")
            if not result:
                msg = _("Unknown policy.")
                raise Exception(msg)
            policy = result[0]
        else:
            # Without policy try to get password policy of host.
            my_host = backend.get_object(object_type=self.host_type,
                                            uuid=config.uuid)
            policy = None
            for uuid in my_host.get_policies():
                p = backend.get_object(object_type="policy", uuid=uuid)
                if p.policy_type == "password":
                    policy = p
                    break
            if not policy:
                msg = _("No password policy configured for host.")
                raise Exception(msg)

        # Check password via policy.
        score = policy.check_password(password, score_only=True)
        return score

    def authorize_token(self, token_uuid, login_interface=None):
        """ Check if given token is allowed to login. """
        # Check host status.
        myhost = backend.get_object(object_type=self.host_type,
                                        uuid=config.uuid)
        if not myhost.enabled:
            message = _("Host disabled")
            raise PolicyException(message)

        # Check host policies.
        myhost.run_policies("authenticate")

        # Check token status.
        token = backend.get_object(object_type="token", uuid=token_uuid)
        if not token:
            message = _("Unknown token.")
            raise PolicyException(message)
        if not token.enabled:
            message = _("Token disabled.")
            raise PolicyException(message)

        # Check token policies.
        token.run_policies("authenticate")

        # Check user status.
        user = backend.get_object(object_type="user", uuid=token.owner_uuid)
        if not user:
            message = _("Unknown user.")
            raise PolicyException(message)
        if not user.enabled:
            message = _("User disabled.")
            raise PolicyException(message)

        # Check user policies.
        user.run_policies("authenticate")

        # Check token role/group policies.
        myhost.authorize_token(token, login_interface=login_interface)

    def _caller_may_act_for(self, username):
        """ The offline tokens of a user are for that user, and for root
        and the OTPme user. Who asks is the kernel's word (SO_PEERCRED),
        the socket being world-writable by design. """
        if self.client_user in ("root", config.user):
            return True
        return bool(username) and self.client_user == username

    def report_share_changes(self, command_args):
        """ fsd says a user changed many files of a share, see
        share_change_alarm.py. fsd runs as that user by then, so any
        local user can call this, but only about themselves. """
        share_uuid = command_args.get('share_uuid')
        user_uuid = command_args.get('user_uuid')
        changes = command_args.get('changes')
        if not share_uuid or not user_uuid or not isinstance(changes, dict):
            return False, "INCOMPLETE_COMMAND"
        share = backend.get_object(object_type="share", uuid=share_uuid)
        if not share:
            return False, "Unknown share."
        user = backend.get_object(object_type="user", uuid=user_uuid)
        if not user:
            return False, "Unknown user."
        if not self._caller_may_act_for(user.name):
            return False, _("Permission denied.")
        host = None
        host_uuid = command_args.get('host_uuid')
        if host_uuid:
            host = backend.get_object(uuid=host_uuid)
        host_name = host.name if host else "unknown"
        share_change_alarm.report(share, user, host_name, changes)
        return True, "Report received."

    def _get_offline_token(self, username):
        from otpme.lib.offline_token import OfflineToken
        offline_token = OfflineToken()
        offline_token.set_user(user=username)
        return offline_token

    def get_offline_tokens(self, username):
        """ The offline tokens of <username> without their secrets, see
        OfflineToken.get_public_tokens(). """
        offline_token = self._get_offline_token(username)
        if not offline_token.status():
            return None
        offline_token.lock()
        try:
            return offline_token.get_public_tokens()
        finally:
            offline_token.unlock()

    def verify_offline_token(self, username, enc_pass=None, password=None,
        otp=None, smartcard_data=None, key_function=None,
        key_function_opts=None, iterations_by_score=None,
        check_pass_strength=False):
        """ Verify an offline login of <username> for a PAM that runs as
        the user (screen unlock) and cannot read the offline tokens.

        PAM builds the passphrase (ssh-agent, smartcard and the user's
        input are in its process), hostd opens the tokens with it and
        verifies, as PamHandler.verify_offline_token() does for root.
        Failures count, see OfflineToken.register_fail(). Only yes or no
        goes back. """
        offline_token = self._get_offline_token(username)
        offline_token.lock()
        try:
            if offline_token.is_locked():
                msg = _("Offline login locked after too many failures.")
                return False, msg
            status = False
            try:
                offline_token.load()
                login_token = offline_token.get()['login_token']
                if login_token.keep_session:
                    offline_token.keep_session = True
                if offline_token.need_encryption:
                    if iterations_by_score is None:
                        iterations_by_score = {}
                    offline_token.set_enc_passphrase(passphrase=enc_pass,
                                    challenge=offline_token.enc_challenge,
                                    key_function=key_function,
                                    key_function_opts=key_function_opts,
                                    iterations_by_score=iterations_by_score,
                                    check_pass_strength=check_pass_strength)
                    offline_token.load()
                    login_token = offline_token.get()['login_token']
                status = login_token.verify(auth_type="clear-text",
                                        session_uuid=offline_token.session_uuid,
                                        password=password,
                                        smartcard_data=smartcard_data,
                                        otp=otp)
            except Exception as e:
                log_msg = _("Offline token verification failed: {username}: {error}", log=True)[1]
                log_msg = log_msg.format(username=username, error=e)
                logger.warning(log_msg)
                status = False
            if status:
                offline_token.reset_fail()
                msg = _("Offline token verified.")
            else:
                count = offline_token.register_fail()
                log_msg = _("Offline login failed: {username} ({count})", log=True)[1]
                log_msg = log_msg.format(username=username, count=count)
                logger.warning(log_msg)
                msg = _("Offline token verification failed.")
        finally:
            offline_token.unlock()
        # Used OTPs and counters to the nodes: the user who unlocks may
        # not ask for that sync, hostd may.
        if status:
            try:
                self._send_daemon_msg(self.name, "sync_token_data")
            except Exception as e:
                log_msg = _("Failed to queue token data sync: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                logger.warning(log_msg)
        return bool(status), msg

    def _handle_offline_command(self, command, username, command_args):
        """ The offline token commands, once the caller may ask. """
        if command == "get_offline_tokens":
            info = self.get_offline_tokens(username)
            if info is None:
                return False, _("No offline tokens saved.")
            return True, info

        if command == "verify_offline_token":
            return self.verify_offline_token(username,
                    enc_pass=command_args.get('enc_pass'),
                    password=command_args.get('password'),
                    otp=command_args.get('otp'),
                    smartcard_data=command_args.get('smartcard_data'),
                    key_function=command_args.get('key_function'),
                    key_function_opts=command_args.get('key_function_opts'),
                    iterations_by_score=command_args.get('iterations_by_score'),
                    check_pass_strength=command_args.get('check_pass_strength', False))

        offline_token = self._get_offline_token(username)
        if not offline_token.status():
            return False, _("No offline tokens saved.")

        if command == "show_offline_tokens":
            offline_token.lock()
            try:
                offline_token.load()
                offline_tokens = offline_token.get()
            finally:
                offline_token.unlock()
            result = {'offline_tokens_pinned': offline_token.pinned}
            for key in offline_tokens:
                result[key] = offline_tokens[key].rel_path
            return True, result

        if command == "pin_offline_token":
            if offline_token.pinned:
                return False, _("Offline tokens already pinned.")
            offline_token.lock()
            try:
                offline_token.pin()
            finally:
                offline_token.unlock()
            return True, _("Offline tokens successfully pinned.")

        if command == "unpin_offline_token":
            if not offline_token.pinned:
                return False, _("Offline tokens not pinned.")
            offline_token.unpin()
            return True, _("Offline tokens successfully unpinned.")

        return False, _("Unknown command: {command}").format(command=command)

    def _process(self, command, command_args, **kwargs):
        """ Handle commands received from host_handler. """
        # all valid commands
        valid_commands = [
                            "get_oid",
                            "get_uuid",
                            "get_realm",
                            "get_realm_uuid",
                            "get_site",
                            "get_site_uuid",
                            "get_site_address",
                            "get_site_auth_fqdn",
                            "get_site_mgmt_fqdn",
                            "get_realm_master_uuid",
                            "get_realm_master_name",
                            "get_realm_master_address",
                            "get_token_dynamic_groups",
                            "get_host_dynamic_groups",
                            "get_site_cert",
                            "get_site_trust_status",
                            "get_user_uuid",
                            "get_user_name",
                            "get_user_site",
                            "get_host_public_key",
                            "get_host_status",
                            "get_pass_strength",
                            "get_radius_client",
                            "authorize_token",
                            "get_offline_tokens",
                            "verify_offline_token",
                            "show_offline_tokens",
                            "pin_offline_token",
                            "unpin_offline_token",
                            "dump_acl_cache",
                            "dump_sync_map",
                            "sync_sites",
                            "sync_objects",
                            "sync_nsscache",
                            "sync_token_data",
                            "resync_objects",
                            "resync_nsscache",
                            "sync_ssh_authorized_keys",
                            "object_exists",
                            "get_sync_status",
                            "get_daemon_socket",
                            "check_share_access",
                            "report_share_changes",
                            "acquire_lock",
                            "release_lock",
                            "reload_radius",
                            "do_daemon_reload",
                        ]

        # Commands that queue expensive daemon jobs or trigger cluster-wide
        # reloads must only be callable by root. The hostd socket is
        # world-writable by design (local realm/site lookups), and
        # client_user is derived from SO_PEERCRED, so a root check is sound.
        #
        # No "sync_objects": the client asks for it after every add and
        # del on a host (CommandHandler.handle_command()), and a user
        # who added or deleted an object had the command fail with
        # "Permission denied." after it was done. It is the incremental
        # sync, and hostd keeps at most one of it waiting however often
        # it is asked (sync_by_command), so it queues nothing up.
        root_only_commands = [
                            "sync_sites",
                            "sync_nsscache",
                            "sync_token_data",
                            "resync_objects",
                            "resync_nsscache",
                            "sync_ssh_authorized_keys",
                            "reload_radius",
                            "dump_acl_cache",
                            "dump_sync_map",
                        ]

        if command in valid_commands:
            if config.debug_level("protocol") > 0:
                log_msg = _("Received command {command} from client: {client}", log=True)[1]
                log_msg = log_msg.format(command=command, client=self.client)
                logger.debug(log_msg)
        else:
            log_msg = _("Received unknown command {command} from client: {client}", log=True)[1]
            log_msg = log_msg.format(command=command, client=self.client)
            logger.warning(log_msg)

        # check if we got a valid command
        if command not in valid_commands:
            message = _("Unknown command: {command}")
            message = message.format(command=command)
            status = False

        elif command in root_only_commands \
        and self.client_user != "root" \
        and self.client_user != "otpme":
            message = _("Permission denied.")
            status = False

        elif command == "do_daemon_reload":
            self._send_daemon_msg(daemon="controld",
                                    command="reload",
                                    timeout=1)
            status = True
            message = _("Daemon reload queued.")

        elif command == "get_realm":
            message = config.realm
            status = True

        elif command == "get_realm_uuid":
            message = config.realm_uuid
            status = True

        elif command == "get_site":
            message = config.site
            status = True

        elif command == "get_site_uuid":
            message = config.site_uuid
            status = True

        elif command == "get_realm_master_uuid":
            message = config.realm_master_uuid
            status = True

        elif command == "get_realm_master_name":
            realm_master = backend.get_object(object_type="node",
                                    uuid=config.realm_master_uuid)
            status = False
            message = _("Unknown node: {node_uuid}")
            message = message.format(node_uuid=config.realm_master_uuid)
            if realm_master:
                message = realm_master.name
                status = True

        elif command == "get_realm_master_address":
            realm_master = backend.get_object(object_type="node",
                                    uuid=config.realm_master_uuid)
            status = False
            message = _("Unknown node: {node_uuid}")
            message = message.format(node_uuid=config.realm_master_uuid)
            if realm_master:
                message = realm_master.address
                status = True

        elif command == "get_site_address":
            status = True
            try:
                realm = command_args['realm']
            except Exception:
                realm = None
            try:
                site = command_args['site']
            except Exception:
                site = None

            if realm and site:
                try:
                    site_address = stuff.get_site_address(realm, site)
                except Exception as e:
                    status = False
                    message = _("Failed to get site address: {error}")
                    message = message.format(error=e)
            else:
                site_address = config.site_address

            if status:
                message = site_address

        elif command == "get_token_dynamic_groups":
            status = True
            try:
                token = command_args['token']
            except KeyError:
                message = _("Missing token.")
                status = False
            if status:
                if not token:
                    message = _("Missing token.")
                    status = False
            if status:
                token_oid = f"token|{config.realm}/{token}"
                token_oid = oid.get(token_oid)
                token = backend.get_object(token_oid)
                if not token:
                    status = False
                    message = _("Unknown token: {token_oid}")
                    message = message.format(token_oid=token_oid)
                if status:
                    message = token.get_dynamic_groups()

        elif command == "get_host_dynamic_groups":
            status = True
            host = backend.get_object(uuid=config.uuid)
            if not host:
                status = False
                message = _("Missing host object.")
            if status:
                message = host.get_dynamic_groups()

        elif command == "get_site_auth_fqdn":
            status = True
            try:
                realm = command_args['realm']
            except Exception:
                realm = None
            try:
                site = command_args['site']
            except Exception:
                site = None

            if realm and site:
                try:
                    auth_fqdn = stuff.get_site_fqdn(realm, site)
                except Exception as e:
                    status = False
                    message = _("Failed to get site address: {error}")
                    message = message.format(error=e)
            else:
                auth_fqdn = config.site_auth_fqdn

            if status:
                message = auth_fqdn

        elif command == "get_site_mgmt_fqdn":
            status = True
            try:
                realm = command_args['realm']
            except Exception:
                realm = None
            try:
                site = command_args['site']
            except Exception:
                site = None

            if realm and site:
                try:
                    mgmt_fqdn = stuff.get_site_fqdn(realm,
                                                    site,
                                                    mgmt=True)
                except Exception as e:
                    status = False
                    message = _("Failed to get site address: {error}")
                    message = message.format(error=e)
            else:
                mgmt_fqdn = config.site_mgmt_fqdn

            if status:
                message = mgmt_fqdn

        elif command == "get_site_trust_status":
            status = True
            try:
                realm_name = command_args['realm']
            except Exception:
                realm_name = None
                message = "INCOMPLETE_COMMAND"
                status = False
            try:
                site_name = command_args['site']
            except Exception:
                site_name = None
                message = "INCOMPLETE_COMMAND"
                status = False

            if status:
                try:
                    stuff.get_site_trust_status(realm_name, site_name)
                    message = "trusted"
                except SiteNotTrusted as e:
                    message = str(e)
                except Exception as e:
                    status = False
                    message = _("Failed to get site trust status: {error}")
                    message = message.format(error=e)

        elif command == "get_site_cert":
            status = True
            try:
                realm_name = command_args['realm']
            except Exception:
                realm_name = None
            if not realm_name:
                message = "INCOMPLETE_COMMAND"
                status = False
            try:
                site_name = command_args['site']
            except Exception:
                site_name = None
            if not site_name:
                message = "INCOMPLETE_COMMAND"
                status = False

            if realm_name and site_name:
                # Load certificate of given site.
                result = backend.search(object_type="site",
                                        attribute="name",
                                        value=site_name,
                                        realm=realm_name,
                                        return_type="instance")
                status = False
                if result:
                    site = result[0]
                    if site.cert:
                        status = True
                        message = site.cert
                    else:
                        message = _("Site does not have a certificate.")
                else:
                    message = _("Unknown site: {site_name}")
                    message = message.format(site_name=site_name)


        elif command == "get_user_site":
            try:
                username = command_args['username']
                status = True
            except Exception:
                username = None
                message = _("{error_code} INCOMPLETE_COMMAND")
                message = message.format(error_code=status_codes.ERR)
                status = False

            if not username:
                message = "INCOMPLETE_COMMAND"
                status = False

            if status:
                if "@" in username:
                    user_name = username.split("@")[0]
                    user_realm = username.split("@")[1]
                else:
                    user_name = username
                    user_realm = config.realm
                u = backend.get_object(object_type="user",
                                        realm=user_realm,
                                        name=user_name)
                if u and u.exists():
                    message = u.site
                    status = True
                else:
                    message = _("Unknown user")
                    status = False


        elif command == "get_user_uuid":
            try:
                username = command_args['username']
            except Exception:
                username = None
                message = _("{error_code} INCOMPLETE_COMMAND")
                message = message.format(error_code=status_codes.ERR)
                status = False

            if username:
                u = backend.get_object(object_type="user",
                                    realm=config.realm,
                                    name=username)
                if u:
                    message = u.uuid
                    status = True
                else:
                    message = _("Unknown user")
                    status = False

        elif command == "get_user_name":
            try:
                user_uuid = command_args['user_uuid']
            except Exception:
                user_uuid = None
                message = "INCOMPLETE_COMMAND"
                status = False

            if user_uuid:
                u = backend.get_object(object_type="user", uuid=user_uuid)
                if u:
                    message = u.name
                    status = True
                else:
                    message = _("Unknown user.")
                    status = False

        elif command == "get_radius_client":
            # For the FreeRADIUS module, which runs as FREERADIUS_USER and
            # has no backend: the client a request comes from, by its
            # NAS-Identifier or else its address, and its auth cache.
            radius_users = ("root", config.user, config.freeradius_user)
            nasid = command_args.get('nasid')
            client_ip = command_args.get('client_ip')
            if self.client_user not in radius_users:
                message = _("Permission denied.")
                status = False
            elif not nasid and not client_ip:
                message = "INCOMPLETE_COMMAND"
                status = False
            else:
                if nasid:
                    search_attr = "name"
                    search_val = nasid
                else:
                    search_attr = "address"
                    search_val = client_ip
                result = backend.search(object_type="client",
                                        attribute=search_attr,
                                        value=search_val,
                                        realm=config.realm,
                                        site=config.site,
                                        return_type="instance")
                status = True
                message = None
                if result:
                    radius_client = result[0]
                    message = {
                            'name'                  : radius_client.name,
                            'auth_cache_enabled'    : radius_client.auth_cache_enabled,
                            'auth_cache_timeout'    : radius_client.auth_cache_timeout,
                            }

        elif command == "object_exists":
            try:
                object_id = command_args['object_id']
                status = True
            except Exception:
                message = "INCOMPLETE_COMMAND"
                status = False

            if status:
                object_id = oid.get(object_id=object_id)
                try:
                    message = backend.object_exists(object_id)
                except Exception as e:
                    status = False
                    message, log_msg = _("Error checking if object exists: {object_id}", log=True)
                    message = message.format(object_id=object_id)
                    log_msg = log_msg.format(object_id=object_id)
                    log_msg = f"{log_msg}: {e}"
                    self.logger.warning(log_msg)

        elif command == "get_oid":
            try:
                object_uuid = command_args['object_uuid']
                status = True
            except Exception:
                message = "INCOMPLETE_COMMAND"
                status = False

            if status:
                try:
                    object_type = command_args['object_type']
                except Exception:
                    object_type = None
                try:
                    object_types = command_args['object_types']
                except Exception:
                    object_types = None
                try:
                    message = backend.get_oid(object_uuid,
                                        object_type=object_type,
                                        object_types=object_types)
                    status = True
                except Exception as e:
                    status = False
                    message = _("Error getting OID")
                    log_msg = _("{message}: {object_uuid}: {error}", log=True)[1]
                    log_msg = log_msg.format(message=message, object_uuid=object_uuid, error=e)
                    logger.warning(log_msg)

        elif command == "get_uuid":
            try:
                object_id = command_args['object_id']
                status = True
            except Exception:
                message = "INCOMPLETE_COMMAND"
                status = False
            if status:
                object_id = oid.get(object_id=object_id)
                try:
                    message = backend.get_uuid(object_id)
                except Exception as e:
                    message = _("Error getting UUID: {object_id}: {error}")
                    message = message.format(object_id=object_id, error=e)
                    status = False

        elif command == "get_host_public_key":
            # The key a host was joined with, out of this host's own
            # copy of the realm. Needed by otpme-shell, which holds the
            # vouch of a remote access session against it, and that must
            # not be asked of a management daemon over the network: the
            # answer decides which host the session may be with.
            #
            # Public by its own name and on every host object, so no
            # more of a secret than the OID and UUID resolution next to
            # it (see the note on root_only_commands above).
            try:
                object_uuid = command_args['object_uuid']
                status = True
            except Exception:
                message = "INCOMPLETE_COMMAND"
                status = False
            if status:
                status = False
                message = _("Unknown host: {object_uuid}")
                message = message.format(object_uuid=object_uuid)
                for object_type in ["host", "node"]:
                    try:
                        x_host = backend.get_object(object_type=object_type,
                                                uuid=object_uuid)
                    except Exception as e:
                        message, log_msg = _("Error getting host public key", log=True)
                        log_msg = f"{log_msg}: {object_uuid}: {e}"
                        self.logger.warning(log_msg)
                        break
                    if not x_host:
                        continue
                    if not x_host.public_key:
                        message = _("Host has no public key: {oid}")
                        message = message.format(oid=x_host.oid)
                        break
                    message = x_host.public_key
                    status = True
                    break

        elif command == "get_host_status":
            myhost = backend.get_object(object_type=self.host_type,
                                            uuid=config.uuid)
            if not myhost:
                message = _("Host object not found")
                status = False
            elif myhost.enabled:
                message = _("Host enabled")
                status = True
            else:
                message = _("Host disabled")
                status = False

        elif command == "authorize_token":
            try:
                token_uuid = command_args['token_uuid']
            except Exception:
                token_uuid = None
                message = "INCOMPLETE_COMMAND"
                status = False

            try:
                login_interface = command_args['login_interface']
            except Exception:
                login_interface = None

            if token_uuid:
                try:
                    self.authorize_token(token_uuid=token_uuid,
                                login_interface=login_interface)
                    message = _("Token authorized to login.")
                    status = True
                except LoginsLimited as e:
                    message = str(e)
                    status = False
                except PolicyException as e:
                    message = str(e)
                    status = False
                except Exception as e:
                    log_msg = _("Internal server error: {error}", log=True)[1]
                    log_msg = log_msg.format(error=e)
                    logger.critical(log_msg)
                    message = _("Internal server error.")
                    status = False

        elif command in ("get_offline_tokens", "verify_offline_token",
                        "show_offline_tokens", "pin_offline_token",
                        "unpin_offline_token"):
            username = command_args.get('username')
            if not username:
                message = "INCOMPLETE_COMMAND"
                status = False
            elif not self._caller_may_act_for(username):
                message = _("Permission denied.")
                status = False
                log_msg = _("Refused {command} of {client_user} for user: {username}", log=True)[1]
                log_msg = log_msg.format(command=command,
                                        client_user=self.client_user,
                                        username=username)
                logger.warning(log_msg)
            else:
                try:
                    status, message = self._handle_offline_command(command,
                                                                username,
                                                                command_args)
                except Exception as e:
                    config.raise_exception()
                    message = str(e)
                    status = False

        elif command == "get_pass_strength":
            status = True
            # Get password to check.
            try:
                password = command_args['password']
            except Exception:
                password = None
                message = _("Need <password>.")
                status = False

            if status:
               # Try to get policy name.
                try:
                    policy_name = command_args['policy']
                except Exception:
                    policy_name = None

                try:
                    message = self.get_password_score(password=password,
                                                policy_name=policy_name)
                    status = True
                except Exception as e:
                    message = str(e)
                    status = False
                    log_msg = message
                    logger.warning(log_msg)

        elif command == "dump_acl_cache":
            try:
                parameter = command_args['parameter']
            except Exception:
                parameter = None

            if parameter:
                if '*' in parameter:
                    object_id = None
                    search_regex = parameter
                else:
                    object_id = parameter
                    search_regex = None
            else:
                object_id = None
                search_regex = None

            try:
                message = cache.dump_acl_cache(object_id=object_id,
                                            search_regex=search_regex)
            except Exception as e:
                message = str(e)
            status = True

        elif command == "dump_sync_map":
            try:
                message = backend.dump_sync_map()
            except Exception as e:
                message = str(e)
            status = True

        elif command == "sync_sites":
            # Build sync command.
            try:
                request_site_cert = command_args['request_site_cert']
            except Exception:
                request_site_cert = False
            sync_attrs = {
                            'request_site_cert' : request_site_cert,
                            }
            try:
                self._send_daemon_msg(self.name, "sync_sites", data=sync_attrs)
                message = _("Command queued: {command}")
                message = message.format(command=command)
                status = True
            except Exception as e:
                config.raise_exception()
                message = _("Failed to send command: {error}")
                message = message.format(error=e)
                status = False

        elif command == "sync_token_data":
            try:
                self._send_daemon_msg(self.name, "sync_token_data")
                message = _("Command queued: {command}")
                message = message.format(command=command)
                status = True
            except Exception as e:
                config.raise_exception()
                message = _("Failed to send command: {error}")
                message = message.format(error=e)
                status = False

        elif command == "sync_objects":
            # Build sync command.
            try:
                realm = command_args['realm']
            except Exception:
                realm = None
            try:
                site = command_args['site']
            except Exception:
                site = None
            sync_attrs = {
                            'realm' : realm,
                            'site' : site,
                            }
            # Send sync command.
            try:
                self._send_daemon_msg(self.name, "sync_objects", data=sync_attrs)
                message = _("Command queued: {command}")
                message = message.format(command=command)
                status = True
            except Exception as e:
                config.raise_exception()
                message = _("Failed to send command: {error}")
                message = message.format(error=e)
                status = False

        elif command == "resync_objects":
            # Build resync command.
            try:
                realm = command_args['realm']
            except Exception:
                realm = None
            try:
                site = command_args['site']
            except Exception:
                site = None
            sync_attrs = {
                            'realm' : realm,
                            'site' : site,
                        }
            # Send resync command.
            try:
                self._send_daemon_msg(self.name, "resync_objects", data=sync_attrs)
                message = _("Command queued: {command}")
                message = message.format(command=command)
                status = True
            except Exception as e:
                config.raise_exception()
                message = _("Failed to send command: {error}")
                message = message.format(error=e)
                status = False

        elif command == "sync_nsscache":
            try:
                self._send_daemon_msg(self.name, "sync_nsscache")
                message = _("Command queued: {command}")
                message = message.format(command=command)
                status = True
            except Exception as e:
                config.raise_exception()
                message = _("Failed to send command: {error}")
                message = message.format(error=e)
                status = False

        elif command == "resync_nsscache":
            try:
                self._send_daemon_msg(self.name, "resync_nsscache")
                message = _("Command queued: {command}")
                message = message.format(command=command)
                status = True
            except Exception as e:
                config.raise_exception()
                message = _("Failed to send command: {error}")
                message = message.format(error=e)
                status = False

        elif command == "sync_ssh_authorized_keys":
            try:
                self._send_daemon_msg(self.name, "sync_ssh_authorized_keys")
                message = _("Command queued: {command}")
                message = message.format(command=command)
                status = True
            except Exception as e:
                config.raise_exception()
                message = _("Failed to send command: {error}")
                message = message.format(error=e)
                status = False

        elif command == "get_sync_status":
            message = json.encode(config.sync_status.copy())
            status = True

        elif command == "reload_radius":
            try:
                cluster_radius_reload()
                status = True
                message = _("Radius reloaded successful.")
            except Exception as e:
                status = False
                message = _("Failed to reload radius: {error}")
                message = message.format(error=e)

        elif command == "get_daemon_socket":
            try:
                daemon = command_args['daemon']
            except Exception:
                daemon = None
            try:
                node_name = command_args['node_name']
            except Exception:
                node_name = None
            try:
                message = stuff.get_daemon_socket(daemon, node_name)
                status = True
            except UnknownObject as e:
                message = e
                status = False

        elif command == "check_share_access":
            # The status says whether access is DENIED: True takes it
            # away from the mount that asks (fs1), False lets it go on.
            # So whatever cannot be checked -- a request that misses an
            # argument, an object that is gone -- answers True: the
            # share of a running mount was deleted, and False let it
            # read and write on until the user logged out.
            try:
                host_uuid = command_args['host_uuid']
            except Exception:
                message = {'message':"INCOMPLETE_COMMAND", 'try_other_node':False}
                status = True
                return self.build_response(status, message)
            try:
                share_uuid = command_args['share_uuid']
            except Exception:
                message = {'message':"INCOMPLETE_COMMAND", 'try_other_node':False}
                status = True
                return self.build_response(status, message)
            try:
                token_uuid = command_args['token_uuid']
            except Exception:
                message = {'message':"INCOMPLETE_COMMAND", 'try_other_node':False}
                status = True
                return self.build_response(status, message)
            try:
                user_uuid = command_args['user_uuid']
            except Exception:
                message = {'message':"INCOMPLETE_COMMAND", 'try_other_node':False}
                status = True
                return self.build_response(status, message)
            # Check realm auth status.
            this_realm = backend.get_object(object_type="realm",
                                            uuid=config.realm_uuid)
            if not this_realm.auth_enabled:
                status = True
                message = {'message':"Realm auth disabled.", 'try_other_node':False}
                return self.build_response(status, message)
            # Check site auth status.
            this_site = backend.get_object(object_type="site",
                                        uuid=config.site_uuid)
            if not this_site.auth_enabled:
                status = True
                message = {'message':"Site auth disabled.", 'try_other_node':False}
                return self.build_response(status, message)
            # Check user status.
            auth_user = backend.get_object(uuid=user_uuid)
            if not auth_user:
                status = True
                message = {'message':"User missing.", 'try_other_node':False}
                return self.build_response(status, message)
            if not auth_user.enabled:
                status = True
                message = {'message':"User disabled.", 'try_other_node':True}
                return self.build_response(status, message)
            # Check token status.
            auth_token = backend.get_object(uuid=token_uuid)
            if not auth_token:
                status = True
                message = {'message':"Token missing.", 'try_other_node':False}
                return self.build_response(status, message)
            if not auth_token.enabled:
                status = True
                message = {'message':"Token disabled.", 'try_other_node':True}
                return self.build_response(status, message)
            # Check host status.
            peer = backend.get_object(uuid=host_uuid)
            if not peer:
                status = True
                message = {'message':"Peer missing.", 'try_other_node':False}
                return self.build_response(status, message)
            if not peer.enabled:
                status = True
                message = {'message':"Peer disabled.", 'try_other_node':False}
                return self.build_response(status, message)
            # Check node status.
            this_node = backend.get_object(uuid=config.uuid)
            if not this_node.enabled:
                status = True
                message = {'message':"Node disabled.", 'try_other_node':True}
                return self.build_response(status, message)
            # Load share
            share = backend.get_object(uuid=share_uuid)
            if not share:
                status = True
                message = {'message':"Unknown share.", 'try_other_node':False}
                return self.build_response(status, message)
            # Block access on disabled share.
            if not share.enabled:
                status = True
                message = {'message':"Share disabled.", 'try_other_node':False}
                return self.build_response(status, message)
            # Only a node of the share serves it.
            share_node_uuids = share.get_nodes(include_pools=True,
                                            return_type="uuid")
            if config.uuid not in share_node_uuids:
                status = True
                message = {'message':"Share not served by this node.", 'try_other_node':True}
                return self.build_response(status, message)
            # Check token assignment.
            if not share.is_assigned_token(token_uuid=token_uuid):
                if not share.is_master_password_token(token_uuid=token_uuid):
                    if not share.is_root_mount_token(token_uuid=token_uuid):
                        if not share.is_no_mount_token(token_uuid=token_uuid):
                            status = True
                            message = {'message':"Share access denied.", 'try_other_node':False}
                            return self.build_response(status, message)
            # Check host limitations.
            if share.limit_by_hosts:
                if not share.is_assigned_host(host_uuid=host_uuid,
                                            include_groups=True,
                                            include_roles=True):
                    status = True
                    message = {'message':"Share host access denied.", 'try_other_node':False}
                    return self.build_response(status, message)
            # Nothing more to do for restore shares.
            if share.restore_share:
                status = False
                message = {'message':"Share access allowed."}
                return self.build_response(status, message)
            # Get share settings.
            if share.directory_mode == "0o000":
                directory_mode = None
            else:
                directory_mode = int(share.directory_mode, 0)
            if share.create_mode == "0o000":
                create_mode = None
            else:
                create_mode = int(share.create_mode, 0)
            # The name, not the GID: the file server resolves it the
            # way it does at mount.
            force_group = None
            if share.force_group_uuid is not None:
                result = backend.search(object_type="group",
                                        attribute="uuid",
                                        value=share.force_group_uuid,
                                        return_type="name")
                if not result:
                    status = True
                    message = {'message':"Unknown force group.", 'try_other_node':False}
                    return self.build_response(status, message)
                force_group = result[0]
            status = False
            message = {
                        'read_only'         : share.read_only,
                        'force_group'       : force_group,
                        'directory_mode'    : directory_mode,
                        'create_mode'       : create_mode,
                        'message'           : "Share access allowed.",
                    }
            return self.build_response(status, message)

        elif command == "report_share_changes":
            status, message = self.report_share_changes(command_args)

        # NOTE: Currently not in use. Was intended to be used with otpme-agent but
        #       we now use ~/.otpme/locks as lock dir. May be used in the future for
        #       other stuff.
        #elif command == "acquire_lock":
        #    status = True
        #    try:
        #        lock_id = command_args['lock_id']
        #    except:
        #        message = "INCOMPLETE_COMMAND"
        #        status = False
        #    try:
        #        lock_type = command_args['lock_type']
        #    except:
        #        message = "INCOMPLETE_COMMAND"
        #        status = False
        #    try:
        #        write = command_args['write']
        #    except:
        #        write = False

        #    if lock_type not in valid_agent_lock_types:
        #        status = False
        #        message = "INVALID_LOCK_TYPE"
        #        log_msg = ("Failed to acquire lock: Permission denied: {lock_type]: {lock_id]", log=True)[1]
        #        log_msg = log_msg.format(lock_type=lock_type, lock_id=lock_id)
        #        logger.warning(log_msg)

        #    if status:
        #        _lock_id = "proc_lock:%s:%s" % lock_id
        #        try:
        #            _lock = locking.acquire_lock(lock_type=lock_type,
        #                                        lock_id=_lock_id,
        #                                        write=write)
        #            status = True
        #            message = "Acquired lock: %s" % lock_id
        #        except Exception as e:
        #            message = "Failed to acquire lock: %s: %s" % (lock_id, e)
        #            status = False

        #elif command == "release_lock":
        #    status = True
        #    try:
        #        lock_id = command_args['lock_id']
        #    except:
        #        message = "INCOMPLETE_COMMAND"
        #        status = False
        #    try:
        #        lock_type = command_args['lock_type']
        #    except:
        #        message = "INCOMPLETE_COMMAND"
        #        status = False
        #    try:
        #        force = command_args['force']
        #    except:
        #        force = False

        #    if lock_type not in valid_agent_lock_types:
        #        status = False
        #        message = "INVALID_LOCK_TYPE"
        #        log_msg = _("Failed to release lock: Permission denied: {lock_type}: {lock_id}", log=True)[1]
        #        logger.warning(log_msg)

        #    if status:
        #        try:
        #            _lock_id = "proc_lock:%s" % lock_id
        #            _lock = locking.get_lock(lock_type, _lock_id)
        #            _lock.release_lock(force=force)
        #            status = True
        #            message = "Released lock: %s" % lock_id
        #        except Exception as e:
        #            status = False
        #            message = "Failed to release lock: %s: %s" % (lock_id, e)

        elif not self.authenticated or not self.peer:
            message = _("Please auth first.")
            status = status_codes.NEED_HOST_AUTH

        response = self.build_response(status, message)
        return response

    def _close(self):
        pass

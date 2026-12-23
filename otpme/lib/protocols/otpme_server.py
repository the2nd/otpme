# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time
import ujson
import signal
import functools
import setproctitle

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import re
from otpme.lib import log
from otpme.lib import net
from otpme.lib import jwt
from otpme.lib import oid
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import encryption
from otpme.lib import multiprocessing
from otpme.lib.pki.utils import check_crl
from otpme.lib.encryption import kex
from otpme.lib.encryption import session_cipher
from otpme.lib.encoding.base import decode
from otpme.lib.protocols import status_codes
#from otpme.lib.protocols.utils import scauth
from otpme.lib.protocols.utils import sshauth
from otpme.lib.protocols.utils import bind_challenge
from otpme.lib.protocols.utils import passauth
from otpme.lib.protocols.request import decode_request
from otpme.lib.protocols.response import build_response
from otpme.lib.daemon.clusterd import check_cluster_status

from otpme.lib.exceptions import *

# How often a long running command says that it is still working, see
# send_keepalive(). Far below any read timeout a client sets, and far
# above what it costs: one small frame.
KEEPALIVE_INTERVAL = 30

REGISTER_BEFORE = []
REGISTER_AFTER = [
                "otpme.lib.encryption.fernet",
                "otpme.lib.encryption.hkdf",
                "otpme.lib.encryption.ec",
                "otpme.lib.encoding.base",
                #"otpme.lib.compression.base",
                "otpme.lib.sotp",
                ]

def register():
    register_config()

def register_config():
    """ Register config stuff. """
    config.register_config_var("server_protocol", str, None)

class OTPmeServer1(object):
    """
    Generic OTPme server protocol class that handles authentication of user,
    node or host
    """
    def __init__(self, client=None, peer_cert=None,
        comm_handler=None, connection=None, **kwargs):
        # Our client connection.
        self.connection = connection
        # Marks connection as new.
        self.new_connection = True
        # When we last told the client that we are still working, see
        # send_keepalive().
        self._last_keepalive = 0.0

        # Get queues to communicate with daemon main process..
        self.comm_handler = comm_handler

        if config.use_api:
            client = "API"

        if not client:
            raise OTPmeException("Need 'client'.")

        # Set server protocol (e.g. check_rapi_opts()).
        config.server_protocol = self.protocol

        # User we authenticate.
        try:
            self.user
        except Exception:
            self.user = None

        # Require host or user auth or none.
        try:
            self.require_auth
        except Exception:
            self.require_auth = "user"

        # Redirect user on login/auth.
        try:
            self.redirect_user
        except Exception:
            self.redirect_user = False

        # The access group we authenticate users against.
        try:
            self.access_group
        except Exception:
            self.access_group = None

        # Indicates that we need to negotiate session key via DH.
        try:
            self.encrypt_session
        except Exception:
            self.encrypt_session = True

        # Indicates that we need to check for a valid client cert.
        try:
            self.require_client_cert
        except Exception:
            self.require_client_cert = True

        try:
            self.require_host
        except Exception:
            self.require_host = True
        try:
            self.verify_host
        except Exception:
            self.verify_host = True
        try:
            self.require_master_node
        except Exception:
            self.require_master_node = True

        try:
            self.require_cluster_status
        except Exception:
            self.require_cluster_status = True

        try:
            self.process_on_master_failover
        except Exception:
            self.process_on_master_failover = False

        try:
            self.allow_sotp_auth
        except Exception:
            self.allow_sotp_auth = False

        try:
            self.require_sotp_auth
        except Exception:
            self.require_sotp_auth = False

        try:
            self.sotp_ag_auth
        except Exception:
            self.sotp_ag_auth = None

        try:
            self.supports_sotp_signing
        except Exception:
            self.supports_sotp_signing = False

        try:
            self.allow_sotp_reuse
        except Exception:
            self.allow_sotp_reuse = False

        try:
            self.check_peer_disabled
        except Exception:
            self.check_peer_disabled = True
        # The commands a disabled peer may still send, on a connection it
        # opened for them alone (see disabled_peer_allowed()). Empty for
        # most protocols: a disabled peer gets nothing from them.
        try:
            self.disabled_peer_commands
        except Exception:
            self.disabled_peer_commands = []
        # Set when a disabled peer opened such a connection.
        self.disabled_peer_session = False
        try:
            self.check_user_disabled
        except Exception:
            self.check_user_disabled = False
        try:
            self.check_token_disabled
        except Exception:
            self.check_token_disabled = False

        # Check who may log in on the host the request comes from? Not
        # where it does not count: join and leave are allowed by the ACLs
        # of the JOIN access group (see OTPmeJoinP1).
        try:
            self.check_host_logins
        except Exception:
            self.check_host_logins = True
        # Authorize host?
        self.authorize_host = self.check_host_logins
        # Share to auth for.
        self.auth_share = None
        # Share instance loaded on preauth for SOTP signature checking.
        self.share_instance = None
        # Object (share or accessgroup) that holds the sign public keys.
        self.sotp_sign_object = None
        # Do SOTP signing?
        self.sotp_signing = False

        self.session_reneg = False

        self.client_proc = None
        self.client_pid = None
        self.client_user = None
        self.client_cn = None

        # Per connection. A worker serves one after the other, and what a
        # login over our socket set (handle_socket_auth()) or a JWT
        # brought (AuthHandler) went into every JWT the worker signed
        # later, and switched off the auth on action policy for them.
        config.socket_auth = False
        # The same for who logged in: an ACL check of a connection that
        # did not log in would pass as the last user who did (see
        # otpme_acl.check_access()).
        #
        # Not in API mode: there is no connection, the client builds us
        # in its own process (OTPmeClient), and who it is came from
        # --auth-token before (init_otpme()). It went with it, and
        # "otpme-script --api --auth-token root/login sign" was "Not
        # logged in.".
        if not config.use_api:
            config.auth_token = None
            config.auth_user = None
            config.auth_session = None

        # Client infos.
        self._peer = None
        # The peer was looked for by the certificate of this connection,
        # found or not (see process()).
        self._peer_searched = False
        self.client = client
        self.client_name = client
        # Get process infos from unix socket client.
        if self.client.startswith("socket://"):
            self.client_proc = re.sub('^socket://([^:]*):([^:]*):([^:]*):([^:]*)$', r'\1',
                                    self.client)
            self.client_pid = re.sub('^socket://([^:]*):([^:]*):([^:]*):([^:]*)$', r'\2',
                                    self.client)
            self.client_user = re.sub('^socket://([^:]*):([^:]*):([^:]*):([^:]*)$', r'\3',
                                    self.client)
            self.require_preauth = False
            self.encrypt_session = False
            self.require_client_cert = False
        else:
            self.client = net.normalize_ip(self.client)

        self.peer_cert = peer_cert
        self.client_cn = None
        self.token = None
        self.src_token = None
        self.src_tokens = {}
        self.token_challenges = {}
        self.redirect_challenge = None
        self.preauth_status = None
        self._sign_key = None

        # Reconfigure logger to add new PID.
        self.logger = log.setup_logger(banner=config.log_name, pid=True,
                                        existing_logger=config.logger)
        if config.use_api:
            # No preauth in API mode.
            self.preauth_status = True
            # No encryption in API mode
            self.encrypt_session = False
        # What the protocol handler wants. The client says in its
        # preauth_check if it encrypts, and may only ask for more: a
        # recorded preauth sent again without encryption would get
        # around everything bound to the session key.
        self.require_encryption = self.encrypt_session

        # Make sure we got a client certificate.
        if self.require_client_cert and not self.peer_cert:
            # Unix sockets do not use SSL.
            if not self.client.startswith("socket://") \
            and not config.use_api:
                msg = _("Client does not offer a certificate: {client}")
                msg = msg.format(client=self.client)
                raise CertVerifyFailed(msg)

        # Some env infos.
        self.proctitle = None
        self.host_type = None
        self.host_name = None
        self.host_realm = None
        self.host_site = None
        self.host_fqdn = None
        self._site_cert = None
        self._my_host = None

        # Infos about authenticated client (user, node, host ...)
        self.authenticated = False
        self.username = None
        self.peer_challenge = None
        # What challenges are bound to (bind_challenge()), from the key
        # exchange of the preauth.
        self.session_key = None
        # The encryption of the connection, once the preauth is done
        # (encryption/session_cipher.py). From then on every message in
        # both directions is encrypted.
        self.session_cipher = None
        self.smartcard_handlers = {}
        self.compresss_response = True

    def signal_handler(self, _signal, frame):
        """ Handle signals """
        if _signal != 15:
            return
        # We run in whatever the process was doing when the signal
        # arrived, so every step here may hit an object in a state it
        # does not expect. Keep going anyway: an exception escaping the
        # handler would surface in the interrupted code instead of
        # exiting the process.
        # Close our connection.
        try:
            self.connection.close()
        except Exception:
            pass
        # Handle multiprocessing cleanup().
        try:
            multiprocessing.cleanup()
        except Exception:
            pass
        # Call protocol handler close().
        try:
            self.close()
        except Exception:
            pass
        os._exit(0)

    @property
    def peer(self):
        if not self._peer:
            return
        if not self.check_peer_disabled:
            return self._peer
        result = backend.search(object_type=self._peer.type,
                                attribute="uuid",
                                value=self._peer.uuid,
                                return_attributes=['last_modified'])
        if not result:
            return
        last_modified = result[0]
        if self._peer.last_modified == last_modified:
            return self._peer
        result = backend.search(object_type=self._peer.type,
                                attribute="uuid",
                                value=self._peer.uuid,
                                return_type="instance")
        self._peer = result[0]
        return self._peer

    @peer.setter
    def peer(self, peer):
        self._peer = peer

    @property
    def from_peer_node(self):
        """ Did another node's daemon send this request?

        Not the local unix socket -- that is our own web layer or a
        command line tool, and whoever runs those is the caller, not a
        node. Not a host or a client either. What is left is a daemon
        on a node, its own or another site's, connecting over the
        network with a node certificate.

        Which is what the internal markers a command may carry hinge
        on: a request that says "the other side already checked this"
        is only worth anything when the other side is a node. """
        peer = self.peer
        if self.client.startswith("socket://"):
            return False
        if peer is None:
            return False
        return peer.type == "node"

    @property
    def from_sso_frontend(self):
        """ Did the SSO web layer send this request?

        It runs on an SSO host of our site (otpme-site add_sso_host) and
        comes with its host certificate, or on a node and comes over our
        local socket as root or the OTPme user. Who uses the socket is
        the kernel's word (SO_PEERCRED), the socket being
        world-writable. Nobody else: the limits of the web layer (e.g.
        the rate limit of /tiqr/auth) hold only for what passes it. """
        if self.client.startswith("socket://"):
            return self.client_user in ("root", config.user)
        peer = self.peer
        if peer is None:
            return False
        if peer.type != "host":
            return False
        from otpme.lib.classes.otpme_object import peer_is_sso_host
        return peer_is_sso_host(peer)

    @property
    def site_key(self):
        """ Load JWT signing key. """
        if self._sign_key is not None:
            site_key = self._sign_key
        else:
            my_site = backend.get_object(object_type="site",
                                        uuid=config.site_uuid)
            site_key = my_site._key
            self._sign_key = site_key
        return site_key

    def init(self):
        """ Init the server (e.g. verify client certificate). """
        # Set our signal handler before pre init to allow the
        # protocol handler to set its own.
        proc_type = multiprocessing.get_proc_type()
        if proc_type == "process":
            signal.signal(signal.SIGTERM, self.signal_handler)
            signal.signal(signal.SIGINT, self.signal_handler)
        # Call child class method.
        self._pre_init()

        # Post-fork logger rebind. The setup_logger call in __init__
        # ran before the child protocol handler had a chance to touch
        # process-wide state via multiprocessing.atfork(); its stream
        # handler is bound to the sys.stdout ref at that time, and its
        # ContextFilter reads the module-global log_banner set then.
        # After _pre_init() the fork is fully settled, so redo the
        # setup here so every protocol emits records from the child
        # PID's fresh state -- otherwise INFO/DEBUG before the first
        # per-command banner change (e.g. set_proctitle) can go
        # missing depending on how the fork left stdio and filters.
        self.logger = log.setup_logger(banner=config.log_name,
                                        pid=True,
                                        existing_logger=config.logger)

        # Check client certificate.
        if self.peer_cert:
            # Get certs common name.
            self.client_cn = self.peer_cert['cn']
            self.client_name = self.client_cn
            # Verify certificate.
            cert_issuer = self.peer_cert['issuer']
            cert_serial = self.peer_cert['serial_number']
            result = backend.search(object_type="ca",
                                    attribute="path",
                                    value=cert_issuer,
                                    return_type="instance")
            if not result:
                msg = _("Client certificated issued by unknown CA: {issuer}: {client_cn}")
                msg = msg.format(issuer=cert_issuer, client_cn=self.client_cn)
                raise CertVerifyFailed(msg)

            issuer_ca = result[0]
            try:
                cert_revoked = check_crl(issuer_ca.crl, cert_serial)
            except Exception as e:
                log_msg = _("Error checking CRL {ca}: {error}", log=True)[1]
                log_msg = log_msg.format(ca=issuer_ca, error=e)
                self.logger.critical(log_msg, exc_info=True)
                raise
            if cert_revoked:
                msg = _("Certificate revoked by CA: {issuer}: {client_cn}")
                msg = msg.format(issuer=cert_issuer, client_cn=self.client_cn)
                raise CertVerifyFailed(msg)

            if not self.client.startswith("socket://") \
            and not self.client_cn \
            and not config.use_api:
                msg = _("Client certificate does not offer a common name: {client}")
                msg = msg.format(client=self.client)
                raise CertVerifyFailed(msg)

        # Set host stuff.
        try:
            self.host_type = config.host_data['type']
            self.host_name = config.host_data['name']
            self.host_realm = config.host_data['realm']
            self.host_site = config.host_data['site']
            self.host_fqdn = f"{self.host_name}.{self.host_site}.{self.host_realm}"
        except Exception:
            if config.realm and not config.use_api:
                msg = ("Missing host data (e.g. realm/site).")
                raise OTPmeException(msg) from None

        # Save proctitle for later use (e.g. when user is authenticated).
        self.proctitle = setproctitle.getproctitle()

        # Call child class method.
        self._post_init()

    def _send_daemon_msg(self, daemon, command,
        data=None, timeout=None, autoclose=False):
        """ Send message to main daemon process. """
        if config.use_api:
            return
        self.comm_handler.send(recipient=daemon,
                                command=command,
                                data=data,
                                timeout=timeout,
                                autoclose=autoclose)

    def close(self):
        """ Handle connection close. """
        if self.proctitle:
            setproctitle.setproctitle(self.proctitle)
        # Call child class method.
        self._close()

    def send(self, command, **kwargs):
        """
        Just an alias for interoperability when using this class as replacement
        for a real connection.
        """
        return self.process(command)

    def recv(self, **kwargs):
        """
        Just an alias for interoperability when using this class as replacement
        for a real connection.
        """
        # Just return the last response.
        return self.last_response

    def _pre_init(self, *args, **kwargs):
        """ Override in protocol handler. """
        pass

    def _post_init(self, *args, **kwargs):
        """ Override in protocol handler. """
        pass

    def _close(self, *args, **kwargs):
        """ Override in protocol handler. """
        pass

    def _start_processing(self, *args, **kwargs):
        """ Override in protocol handler. """
        pass

    def _stop_processing(self, *args, **kwargs):
        """ Override in protocol handler. """
        pass

    def _start_preauth(self, command, command_args):
        """ Override in protocol handler. """
        pass

    def _preauth_check(self, preauth_args):
        """ Override in protocol handler. """
        pass

    def _end_preauth(self, command, command_args, preauth_result):
        """ Override in protocol handler. """
        pass

    def _start_host_auth(self, command, command_args, **kwargs):
        """ Override in protocol handler. """
        pass

    def _end_host_auth(self, command, command_args, auth_status, auth_response):
        """ Override in protocol handler. """
        pass

    def get_encrypt_session(self, command_args):
        """ If the client of a preauth_check wants the session encrypted.
        It may ask for more than the protocol handler wants, never for
        less (require_encryption). """
        try:
            encrypt_session = command_args['encrypt_session']
        except KeyError:
            encrypt_session = False
        if self.require_encryption and not encrypt_session:
            msg = _("This daemon only takes encrypted sessions.")
            raise OTPmeException(msg)
        return encrypt_session

    def _host_auth_check(self, command_args):
        """ Override in protocol handler: raise to refuse a peer whose
        host key was verified. command_args are those of the last
        auth_host request, the one with the client response. """
        pass

    def _start_user_auth(self, command, command_args, **kwargs):
        """ Override in protocol handler. """
        pass

    def _end_user_auth(self, command, command_args, auth_status, auth_response):
        """ Override in protocol handler. """
        pass

    def _get_site_cert(self):
        """ Load site certificate. """
        if self._site_cert:
            return self._site_cert
        if config.debug_level("host_auth") > 0:
            log_msg = _("Loading site certificate.", log=True)[1]
            self.logger.debug(log_msg)
        own_site = backend.get_object(object_type="site",
                                    uuid=config.site_uuid)
        self._site_cert = own_site._cert
        return self._site_cert

    def _get_host(self):
        """ Load host object. """
        if self._my_host:
            return self._my_host
        self._my_host = backend.get_object(object_type=self.host_type,
                                            uuid=config.uuid)
        return self._my_host

    def _ident_site(self, ident_challenge):
        """ Identify host/node/site via challenge/response. """
        my_host = self._get_host()
        if my_host.type != "node":
            msg = "Only nodes can process ident site requests."
            raise OTPmeException(msg)
        # Sing challenge with site cert.
        site_cert = self._get_site_cert()
        if config.debug_level("host_auth") > 0:
            log_msg = _("Signing ident challenge.", log=True)[1]
            self.logger.debug(log_msg)
        try:
            ident_response = site_cert.sign(data=ident_challenge,
                                            encoding="base64")
        except Exception as e:
            config.raise_exception()
            msg = _("Failed to sign ident challenge: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        response = {}
        response['site_cert'] = site_cert.cert
        response['ident_response'] = ident_response
        return response

    def disabled_peer_allowed(self, command, command_args):
        """ Whether a disabled peer may send this request.

        Only where the protocol names commands for it
        (disabled_peer_commands), and only on a connection the peer
        opened for them: it says so in its preauth_check. A peer that
        does not say so is refused right there, as it always was -- that
        refusal is how hostd learns that its host was disabled, and it
        switches itself off on it. So a disabled peer never gets a
        connection that looks like an ordinary one.
        """
        if not self.disabled_peer_commands:
            return False
        # Getting the connection up says nothing about the site.
        if command in ("get_proto", "ping", "ident"):
            return True
        if command == "preauth_check":
            if not (command_args or {}).get('disabled_peer'):
                return False
            self.disabled_peer_session = True
            return True
        if not self.disabled_peer_session:
            return False
        # What the client sends after the preauth check to learn that it
        # has to authenticate, and the host authentication itself.
        if command in ("status", "auth_host"):
            return True
        return command in self.disabled_peer_commands

    def check_cluster_status(self):
        skip_master_failover = False
        if self.process_on_master_failover:
            skip_master_failover = True
        check_cluster_status(skip_master_failover=skip_master_failover)

    def handle_start_stop(method):
        """ Handle calling of _start_processing()/_stop_processing(). """
        def wrapper(self, *args, **kwargs):
            # Run child class pre method.
            self._start_processing(*args, **kwargs)
            # Start original method.
            result = method(self, *args, **kwargs)
            # Run child class post method.
            self._stop_processing(*args, **kwargs)
            return result

        # Update func/method.
        functools.update_wrapper(wrapper, method)
        if not hasattr(wrapper, '__wrapped__'):
            # Python 2.7
            wrapper.__wrapped__ = method

        return wrapper

    def handle_socket_auth(self):
        """ Handle auth via user from socket. """
        result = backend.search(object_type="user",
                                attribute="name",
                                value=self.client_user,
                                return_type="instance")
        if not result:
            msg = _("Unknown user: {user}")
            msg = msg.format(user=self.client_user)
            raise OTPmeException(msg)
        user = result[0]
        try:
            default_token = user.get_default_token()
        except Exception as e:
            msg = str(e)
            raise OTPmeException(msg) from e
        self.authenticated = True
        self.username = self.client_user
        config.auth_user = user
        config.auth_token = default_token
        config.socket_auth = True

    @handle_start_stop
    def process(self, data):
        """ Process command. """
        #if len(data) == 0:
        #    log_msg = _("Client '{client}' closed connection.", log=True)[1]
        #    log_msg = log_msg.format(client=self.client)
        #    self.logger.warning(log_msg)
        #    message = "Bye bye..."
        #    raise ClientQuit(message)
        peer_disabled = False
        if not config.use_api:
            if config.host_type == "node":
                if self.new_connection:
                    if self.require_master_node:
                        try:
                            current_master_node = multiprocessing.master_node['master']
                        except Exception:
                            current_master_node = None
                        if current_master_node != config.host_data['name']:
                            message = "Please connect to master node."
                            status = status_codes.CLUSTER_NOT_READY
                            return self.build_response(status, message)
                    if self.require_cluster_status:
                        try:
                            self.check_cluster_status()
                        except MasterFailover as e:
                            message = str(e)
                            status = status_codes.MASTER_FAILOVER
                            return self.build_response(status, message)
                        except Exception as e:
                            message = str(e)
                            status = status_codes.CLUSTER_NOT_READY
                            return self.build_response(status, message)
                    # Check if host is enabled.
                    result = backend.search(object_type="node",
                                            attribute="uuid",
                                            value=config.uuid,
                                            return_attributes=['uuid', 'enabled'])
                    enabled = result[config.uuid]['enabled'][0]
                    if not enabled:
                        status = status_codes.NO_CLUSTER_SERVICE
                        message = "No cluster serivce on this node."
                        return self.build_response(status, message)
                    self.new_connection = False

            # Try to get peer object from client cert. Once per
            # connection, also when none is found: a backup server knows
            # the nodes but not the other hosts, and for a host as its
            # client it searched again with every request -- two index
            # searches per block, 40% of a restore.
            if not self.peer and not self._peer_searched:
                if self.client.startswith("socket://"):
                    self.peer = backend.get_object(uuid=config.uuid)
                elif self.client_cn:
                    self._peer_searched = True
                    try:
                        self.peer = self.get_peer_from_cert()
                    except Exception as e:
                        if self.require_host:
                            config.raise_exception()
                            msg, log_msg = _("Unable to get peer from certificate CN: {error}", log=True)
                            msg = msg.format(error=e)
                            log_msg = log_msg.format(error=e)
                            self.logger.warning(log_msg)
                            raise ServerQuit(msg) from e
                if self.peer:
                    if config.debug_level("host_auth") > 0:
                        log_msg = _("Found valid peer {peer_type}: {peer_name}", log=True)[1]
                        log_msg = log_msg.format(peer_type=self.peer.type,
                                                peer_name=self.peer.name)
                        self.logger.debug(log_msg)
            if self.require_host:
                if not self.peer:
                    msg, log_msg = _("Unknown node/host: {client_cn}", log=True)
                    msg = msg.format(client_cn=self.client_cn)
                    log_msg = log_msg.format(client_cn=self.client_cn)
                    self.logger.warning(log_msg)
                    raise ServerQuit(msg)

            # Make sure peer is not disabled. Refused below, once the
            # request is read: what a disabled peer may still do depends
            # on the command (disabled_peer_allowed()).
            if self.check_peer_disabled:
                if self.peer and not self.peer.enabled:
                    peer_disabled = True

        # Make sure auth user is enabled.
        if self.check_user_disabled:
            if config.auth_user and not config.auth_user.enabled:
                status = False
                message = _("Auth user is disabled: {auth_user}")
                message = message.format(auth_user=config.auth_user.name)
                return self.build_response(status, message)

        # Make sure auth token is enabled.
        if self.check_token_disabled:
            if config.auth_token and not config.auth_token.enabled:
                status = False
                message = _("Auth token is disabled: {auth_token}")
                message = message.format(auth_token=config.auth_token.rel_path)
                return self.build_response(status, message)

        # Decode request. Once the connection is encrypted, a request
        # that is not is refused (protocols/message.py).
        try:
            command, \
            command_args, \
            binary_data = self.decode_request(data, cipher=self.session_cipher)
        except Exception as e:
            config.raise_exception()
            msg, log_msg = _("Received invalid request: {error}", log=True)
            msg = msg.format(error=e)
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)
            raise ServerQuit(msg) from e

        # Allow "quit" also for disabled hosts.
        if command == "quit":
            msg = "Bye bye..."
            raise ClientQuit(msg)

        if peer_disabled:
            if not self.disabled_peer_allowed(command, command_args):
                status = status_codes.HOST_DISABLED
                message = _("{peer_type} is disabled: {peer_fqdn}")
                message = message.format(peer_type=self.peer.type, peer_fqdn=self.peer.fqdn)
                return self.build_response(status, message)

        if command == 'get_proto':
            message = _("Using protocol: {protocol}")
            message = message.format(protocol=self.protocol)
            status = True
            return self.build_response(status, message)

        if command == "ping":
            message = "pong"
            status = True
            return self.build_response(status, message)

        if command == "ident":
            try:
                ident_challenge = command_args['ident_challenge']
            except Exception:
                message = "Invalid ident request: Challenge missing"
                status = False
                return self.build_response(status, message)
            # Make sure challenge is "bytes".
            ident_challenge = ident_challenge.encode()
            try:
                ident_response = self._ident_site(ident_challenge)
                ident_status = True
            except Exception as e:
                config.raise_exception()
                message = "Ident command failed: Internal server error"
                log_msg = _("Error in OTPmeServer1._ident_site(): {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
                status = False
                return self.build_response(status, message)
            return self.build_response(ident_status, ident_response)

        if command == "preauth_check":
            # Reject preauth if already authenticated to prevent
            # session key reset and user context switching.
            if self.authenticated:
                status = False
                message = _("Already authenticated.")
                return self.build_response(status, message)
            if config.debug_level("protocol") > 0:
                log_msg = _("Processing 'preauth_check' command for client: {client}", log=True)[1]
                log_msg = log_msg.format(client=self.client_name)
                self.logger.debug(log_msg)
            try:
                self.encrypt_session = self.get_encrypt_session(command_args)
            except OTPmeException as e:
                status = False
                message = str(e)
                return self.build_response(status, message)
            try:
                enc_key = command_args['enc_key']
            except KeyError:
                enc_key = None
            try:
                self.session_reneg = command_args['reneg']
            except KeyError:
                pass
            try:
                preauth_request = command_args['preauth_request']
            except KeyError as err:
                msg = (_("Protocol violation: Missing preauth request"))
                raise ServerQuit(msg) from err

            # Notify protocol handler about the preauth start.
            try:
                self._start_preauth(command, command_args)
            except Exception as e:
                config.raise_exception()
                log_msg = _("Error in OTPmeServer1._start_preauth(): {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)

            # Do preauth.
            try:
                preauth_result = self.handle_preauth(preauth_request,
                                                    enc_key=enc_key)
            except Exception as e:
                #config.raise_exception()
                status = False
                message = _("Preauth failed.")
                log_msg = _("Error in OTPmeServer1.handle_preauth(): {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
                return self.build_response(status, message)

            # Notify protocol handler about the preauth end.
            try:
                self._end_preauth(command, command_args, preauth_result)
            except Exception as e:
                config.raise_exception()
                log_msg = _("Error in OTPmeServer1._end_preauth(): {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
            # Return result.
            return preauth_result

        # Make sure preauth check was successful.
        if self.require_preauth:
            if self.preauth_status is None:
                msg = "Protocol violation: Preauth check required"
                raise ServerQuit(msg)

            if self.preauth_status is False:
                msg = "Preauth check failed"
                raise ServerQuit(msg)

        # Make sure we have a session key.
        if self.encrypt_session:
            if not self.session_key:
                msg = "Protocol violation: Encryption required"
                raise ServerQuit(msg)

        # Any response below should be encrypted!
        if command == "auth":
            if self.authenticated and self.username:
                message = _("Successfully authenticated as user '{username}'.")
                message = message.format(username=self.username)
                status = True
            else:
                message = "Not authenticated."
                status = status_codes.NEED_USER_AUTH
            return self.build_response(status, message)

        if command == "auth_verify":
            message = "Please send auth request with password."
            status = status_codes.NEED_USER_AUTH
            return self.build_response(status, message)

        if command == "session_refresh":
            message = "Please send auth request with SRP as password."
            status = status_codes.NEED_USER_AUTH
            return self.build_response(status, message)

        if command == "session_reneg":
            self.session_reneg = True
            message = "Please send auth request with SROTP as password."
            status = status_codes.NEED_USER_AUTH
            return self.build_response(status, message)

        if command == "logout":
            message = "Please send auth request with SLP as password."
            status = status_codes.NEED_USER_AUTH
            return self.build_response(status, message)

        if command == "login":
            if self.authenticated and self.username:
                message = _("Successfully logged in as user '{username}'.")
                message = message.format(username=self.username)
                status = True
            else:
                message = "Not logged in."
                status = status_codes.NEED_USER_AUTH
            return self.build_response(status, message)

        if command == "status":
            if self.authenticated and self.username:
                message = _("Logged in as user '{username}'.")
                message = message.format(username=self.username)
                status = True
            elif self.authenticated:
                message = _("Authenticated: {peer}")
                message = message.format(peer=self.peer)
                status = True
            else:
                if self.require_auth == "user":
                    message = _("Not logged in.")
                    status = status_codes.NEED_USER_AUTH
                elif self.require_auth == "host":
                    message = _("Peer not authenticated.")
                    status = status_codes.NEED_HOST_AUTH
                else:
                    message = _("No auth required.")
                    status = True
            return self.build_response(status, message)

        if command == "auth_host":
            # Notify protocol handler about the host auth start.
            try:
                self._start_host_auth(command, command_args)
            except Exception as e:
                config.raise_exception()
                log_msg = _("Error in OTPmeServer1._start_host_auth(): {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
            # Try to authenticate the host.
            try:
                host_auth_response = self.authenticate_host(command, command_args)
                auth_status = True
            except Exception as e:
                auth_status = False
                host_auth_response = str(e)
            # Notify protocol handler about the host auth status.
            try:
                self._end_host_auth(command,
                                    command_args,
                                    auth_status,
                                    host_auth_response)
            except Exception as e:
                config.raise_exception()
                log_msg = _("Error in OTPmeServer1._end_host_auth(): {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)

            return self.build_response(auth_status, host_auth_response)

        if command == "do_auth" \
        or command == "auth_login" \
        or command == "auth_unlock" \
        or command == "auth_logout":
            if config.host_type != "node":
                message = "bNo auth on hosts."
                status = False
                return self.build_response(status, message)
            # Notify protocol handler about the auth start.
            try:
                self._start_user_auth(command, command_args)
            except Exception as e:
                config.raise_exception()
                log_msg = _("Error in OTPmeServer1._start_user_auth(): {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
            # Try to authenticate the user.
            try:
                user_auth_response = self.authenticate_user(command, command_args)
                auth_status = True
            except OTPmeException as e:
                log_msg = _("Error authenticating user: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                message = _("AUTH_FAILED", log=True)[1]
                status = False
                config.raise_exception()
                return self.build_response(status, message)
            except Exception as e:
                config.raise_exception()
                log_msg = _("Error in authenticate_user(): {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
                auth_status = False
                user_auth_response = "Internal server error."
            # Notify protocol handler about the auth status.
            try:
                self._end_user_auth(command,
                                    command_args,
                                    auth_status,
                                    user_auth_response)
            except Exception as e:
                config.raise_exception()
                log_msg = _("Error in OTPmeServer1._end_user_auth(): {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)

            return self.build_response(auth_status, user_auth_response)

        # If we found no command to handle pass it on to our child class.
        try:
            response = self._process(command=command,
                                    command_args=command_args,
                                    binary_data=binary_data)
        except ConnectionHijacked:
            # The handler has stopped speaking our protocol on this
            # connection and handed the socket to something else (racd
            # splices two of them and what travels is SSH). Passed on to
            # the connection handler, which knows not to answer: a
            # response built here would be written into the middle of
            # whatever is using the socket now, and the far end would
            # see our framing in its own stream.
            raise
        except Exception as e:
            config.raise_exception()
            log_msg = _("Error in OTPmeServer1._process(): {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
            message = "Internal server error."
            status = False
            response = self.build_response(status, message)
        return response

    def handle_preauth(self, preauth_request, enc_key=None):
        """ Handle preauth request. """
        if self.session_cipher is not None:
            # One key exchange per connection: a second one would start
            # the counters of the new keys at zero on an encrypted
            # connection.
            msg = _("Protocol violation: Connection is already encrypted.")
            raise ServerQuit(msg)
        if self.encrypt_session:
            if enc_key is None:
                status = False
                message = (_("Preauth request misses encryption key."))
                return self.build_response(status, message)
            if config.debug_level("protocol") > 0:
                log_msg = _("Decrypting preauth request key...", log=True)[1]
                self.logger.debug(log_msg)
            try:
                enc_key = decode(enc_key, "hex")
                enc_key = self.site_key.decrypt(ciphertext=enc_key,
                                                algorithm="SHA256",
                                                cipher='PKCS1_OAEP')
            except Exception as e:
                log_msg = _("Failed to decrypt preauth key: {peer}: {error}", log=True)[1]
                log_msg = log_msg.format(peer=self.peer, error=e)
                self.logger.critical(log_msg)
                status = False
                message = _("Failed to decrypt preauth key: {peer}")
                message = message.format(peer=self.peer)
                config.raise_exception()
                return self.build_response(status, message)

        # Decode/decrypt preauth request.
        if self.encrypt_session:
            log_msg = _("Decrypting preauth request...", log=True)[1]
        else:
            log_msg = _("Decoding preauth request...", log=True)[1]
        if config.debug_level("protocol") > 0:
            self.logger.debug(log_msg)
        try:
            if self.encrypt_session:
                preauth_request = session_cipher.preauth_decrypt(enc_key,
                                                            preauth_request)
            request = ujson.loads(preauth_request)
        except Exception as e:
            config.raise_exception()
            message, log_msg = _("Unable to decode preauth request: {error}", log=True)
            message = message.format(error=e)
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)
        try:
            preauth_args = request['command_args']
        except Exception:
            msg = _("Received invalid request: Preauth args missing")
            raise OTPmeException(msg) from None

        # Do preauth check of protocol handler.
        try:
            self._preauth_check(preauth_args)
        except Exception as e:
            message, log_msg = _("Preauth check failed: {error}", log=True)
            message = message.format(error=e)
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)

        # Key exchange of the session (encryption/kex.py). Done here,
        # before the preauth response is built: that binds smartcard
        # challenges to the session key. The connection is encrypted
        # only after the (unencrypted) preauth response is sent.
        kex_method = None
        kex_reply = None
        pending_cipher = None
        if self.encrypt_session:
            try:
                kex_offer = preauth_args['kex_offer']
            except Exception:
                status = False
                message = (_("Invalid preauth request: Missing key exchange offer."))
                return self.build_response(status, message)
            try:
                kex_method, \
                kex_reply, \
                kex_secret, \
                kex_transcript = kex.respond(kex_offer)
            except Exception as e:
                message, log_msg = _("Key exchange failed: {error}", log=True)
                message = message.format(error=e)
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                status = False
                return self.build_response(status, message)
            pending_cipher = session_cipher.SessionCipher(kex_secret,
                                                        kex_transcript,
                                                        "server")
            self.session_key = pending_cipher.binding

        # Try to get username.
        try:
            username = preauth_args['username']
        except Exception:
            username = None

        if not username and self.require_auth == "user":
            status = False
            message = "User authentication required."
            return self.build_response(status, message)

        if username and self.require_auth == "host":
            status = False
            message = "User authentication not allowed."
            return self.build_response(status, message)

        # Try to get client name.
        try:
            client = preauth_args['client']
        except Exception:
            client = None
        # Try to get client IP.
        try:
            client_ip = preauth_args['client_ip']
        except Exception:
            client_ip = None

        # Get user.
        if username:
            self.user = backend.get_object(object_type="user",
                                            realm=config.realm,
                                            name=username,
                                            run_policies=True,
                                            _no_func_cache=True)
            if not self.user:
                status = False
                message = "AUTH_FAILED"
                log_msg = _("Unknown user: {username}", log=True)[1]
                log_msg = log_msg.format(username=username)
                self.logger.warning(log_msg)
                return self.build_response(status, message)

            if not self.user.enabled:
                status = False
                message = "AUTH_FAILED"
                log_msg = _("User disabled: {username}", log=True)[1]
                log_msg = log_msg.format(username=username)
                self.logger.warning(log_msg)
                return self.build_response(status, message)

        # Get accessgroup to auth with.
        if not self.access_group:
            if client:
                try:
                    self.access_group = self.get_access_group(client=client)
                except Exception as e:
                    log_msg = _("Failed to get accessgroup of client: {client}: {error}", log=True)[1]
                    log_msg = log_msg.format(client=client, error=e)
                    self.logger.warning(log_msg)
                    message = _("Unable to get client accessgroup: {client}")
                    message = message.format(client=client)
                    status = False
                    return self.build_response(status, message)
            elif client_ip:
                try:
                    self.access_group = self.get_access_group(client_ip=client_ip)
                except Exception as e:
                    log_msg = _("Failed to get accessgroup of client: {client}: {error}", log=True)[1]
                    log_msg = log_msg.format(client=client, error=e)
                    self.logger.warning(log_msg)
                    message = _("Unable to get client accessgroup: {client}")
                    message = message.format(client=client)
                    status = False
                    return self.build_response(status, message)
            elif self.peer:
                try:
                    self.access_group = self.get_access_group(host=self.peer.name)
                except Exception as e:
                    log_msg = _("Failed to get accessgroup of host: {client}: {error}", log=True)[1]
                    log_msg = log_msg.format(client=client, error=e)
                    self.logger.warning(log_msg)
                    message = _("Unable to get host accessgroup: {client}")
                    message = message.format(client=client)
                    status = False
                    return self.build_response(status, message)
            else:
                self.access_group = config.realm_access_group

        # Debug stuff.
        if username and config.debug_enabled:
            # Set debug user e.g. to debug timings.
            config.debug_user = username
            if config.loglevel == "DEBUG":
                # In debug mode its handy to have username included in loglines.
                log_banner = f"{config.log_name}:{username}(unauth):"
                self.logger = log.setup_logger(banner=log_banner,
                                                existing_logger=config.logger,
                                                pid=True)

        # Check if peer wants redirect.
        try:
            redirect = preauth_args['redirect']
        except Exception:
            redirect = True
        # Check if peer wants JWT auth.
        try:
            jwt_auth = preauth_args['jwt_auth']
        except Exception:
            jwt_auth = False
        # Try to get preauth challenge.
        try:
            challenge = preauth_args['preauth_challenge']
        except Exception as e:
            challenge = None
        # Check if this is a login request.
        try:
            login = preauth_args['login']
        except Exception:
            login = False
        # Check if this is a logout request.
        try:
            logout = preauth_args['logout']
        except Exception:
            logout = False
        # Check if this request needs a token.
        try:
            need_token = preauth_args['need_token']
        except Exception:
            need_token = False
        # Check if this is a pam login.
        if self.check_host_logins:
            try:
                self.authorize_host = preauth_args['authorize_host']
            except Exception:
                pass
        # Share to auth for.
        try:
            share = preauth_args.pop('share')
        except KeyError:
            share = None
        # Build preauth response.
        try:
            preauth_response = self.build_preauth_response(challenge=challenge,
                                username=username,
                                need_token=need_token,
                                redirect=redirect,
                                jwt_auth=jwt_auth,
                                share=share,
                                login=login,
                                logout=logout)
            status = True
        except Exception as e:
            config.raise_exception()
            status = False
            message = (_("Failed to build preauth response."))
            return self.build_response(status, message)

        # The answer to the key exchange. Inside the encrypted preauth
        # response: the client takes it only from the server that could
        # read its preauth key.
        if kex_method is not None:
            preauth_response['kex'] = kex_method
            preauth_response['kex_reply'] = kex_reply

        # Encode/encrypt preauth response.
        try:
            preauth_response = ujson.dumps(preauth_response)
            if self.encrypt_session:
                preauth_response = session_cipher.preauth_encrypt(enc_key,
                                                        preauth_response,
                                                        response=True)
        except Exception as e:
            config.raise_exception()
            msg = (_("Failed to encrypt preauth response."))
            raise OTPmeException(msg) from e

        # Build response.
        response = {
                'type'          : 'preauth',
                'preauth_response' : preauth_response,
                }

        if config.debug_level("protocol") > 0:
            log_msg = _("Sending preauth response.", log=True)[1]
            self.logger.debug(log_msg)

        # The outer response is sent unencrypted: the client has the
        # keys only once it read it. Every message after it is encrypted.
        response = self.build_response(status, response)
        self.session_cipher = pending_cipher
        return response

    def get_share_instance(self, share):
        """ Get share instance by share ID (<realm>/<site>/<share>). """
        try:
            share_realm, \
            share_site, \
            share_name = stuff.split_share_id(share)
        except Exception:
            msg = _("Failed to parse share ID: {share}")
            msg = msg.format(share=share)
            raise OTPmeException(msg)
        share_oid = f"share|{share_realm}/{share_site}/{share_name}"
        share_oid = oid.get(share_oid)
        share_instance = backend.get_object(share_oid)
        if not share_instance:
            msg = _("Unknown share: {share}")
            msg = msg.format(share=share)
            raise OTPmeException(msg)
        return share_instance

    def get_accessgroup_instance(self, access_group):
        """ Get accessgroup instance by name. """
        ag_instance = backend.get_object(object_type="accessgroup",
                                        realm=config.realm,
                                        site=config.site,
                                        name=access_group)
        if not ag_instance:
            msg = _("Unknown accessgroup: {access_group}")
            msg = msg.format(access_group=access_group)
            raise OTPmeException(msg)
        return ag_instance

    def set_sotp_signing(self, share=None):
        """ Decide if the client has to sign the SOTP it authenticates with.

        The object that guards the resource holds the sign public keys,
        so it also decides: the share for a share request, else the
        accessgroup we authenticate against. The accessgroup case only
        applies to protocols that can handle a signed SOTP.

        An accessgroup without forced signing only requires it from users
        whose sign public key it holds. This is what makes it possible to
        enable signing while users are still getting their keys. With
        force enabled the key is required, so a user without one fails.
        """
        self.sotp_signing = False
        self.sotp_sign_object = None
        if share:
            if not self.share_instance \
            or self.share_instance.share_id != share:
                self.share_instance = self.get_share_instance(share)
            if self.share_instance.sotp_signing:
                self.sotp_signing = True
                self.sotp_sign_object = self.share_instance
                return
        else:
            self.share_instance = None
        if not self.supports_sotp_signing:
            return
        if not self.access_group:
            return
        ag_instance = self.get_accessgroup_instance(self.access_group)
        if not ag_instance.sotp_signing:
            return
        if not ag_instance.force_sotp_signing:
            # No user to decide for means we cannot tell if a key exists.
            # Requiring the signature is the safe direction: the request
            # fails instead of passing unsigned.
            if self.user:
                sign_key = ag_instance.get_sign_public_key(self.user.uuid)
                if not sign_key:
                    return
        self.sotp_signing = True
        self.sotp_sign_object = ag_instance

    def build_preauth_response(self, challenge=None, username=None,
        login=False, logout=False, redirect=True, share=None,
        jwt_auth=False, need_token=False):
        """ Build preauth response. """
        # Sign preauth challenge.
        preauth_response = None
        if challenge:
            # Load site certificate.
            site_cert = self._get_site_cert()
            if config.debug_level("protocol") > 0:
                log_msg = _("Signing preauth challenge.", log=True)[1]
                self.logger.debug(log_msg)
            try:
                preauth_response = site_cert.sign(data=challenge, encoding="base64")
            except Exception as e:
                config.raise_exception()
                msg = _("Failed to sign preauth challenge: {error}")
                msg = msg.format(error=e)
                raise OTPmeException(msg) from e

        check_redirect = True
        if not redirect:
            check_redirect = False
        if jwt_auth:
            check_redirect = False

        preauth_done = False
        # For host/node preauth we are done here.
        if self.require_auth == "host":
            preauth_done = True
        # If we do not require any authentication we are also done.
        if not self.require_auth:
            preauth_done = True

        # Without a user there is nobody to redirect, so this does not
        # depend on whether the peer follows redirects. The SSO portal on
        # a host connects to authd without a user and with
        # follow_redirect=False (fido2_auth_*, tiqr_auth_*): asked only
        # under check_redirect, that went on to the user checks below
        # with self.user None.
        if preauth_done and not username and not jwt_auth:
            self.preauth_status = True
            preauth_response = {
                    'realm'                 : config.realm,
                    'site'                  : config.site,
                    'time'                  : time.time(),
                    'status'                : self.preauth_status,
                    'status_message'        : "Host preauth",
                    'preauth_response'      : preauth_response,
                    }
            return preauth_response

        if check_redirect:
            if preauth_done:
                self.preauth_status = True

            if self.user and self.redirect_user:
                # If user is from an other site we have to do redirected authentication.
                if self.user.site_uuid != config.site_uuid and not self.session_reneg:
                    user_site = backend.get_object(object_type="site",
                                                uuid=self.user.site_uuid)
                    if config.site_uuid not in user_site.trusted_sites:
                        log_msg = _("Redirecting authentication for user from other site: {realm}/{site}/{user}", log=True)[1]
                        log_msg = log_msg.format(realm=self.user.realm, site=self.user.site, user=self.user.name)
                        self.logger.debug(log_msg)
                        preauth_response = self.gen_jwt_auth_response(self.user,
                                                        login,
                                                        preauth_response,
                                                        redirect=True)
                        return preauth_response

        # Check if user exists.
        if username and not self.user:
            self.preauth_status = False
            preauth_response = {
                    'realm'                 : config.realm,
                    'site'                  : config.site,
                    'time'                  : time.time(),
                    'status'                : self.preauth_status,
                    'status_message'        : "Login failed",
                    'preauth_response'      : preauth_response,
                    }
            log_msg = _("Unknown user: {username}", log=True)[1]
            log_msg = log_msg.format(username=username)
            self.logger.warning(log_msg)
            return preauth_response

        if logout:
            self.preauth_status = True
            message = (_("Preauth done for logout request."))
            preauth_response = {
                    'realm'                 : config.realm,
                    'site'                  : config.site,
                    'time'                  : time.time(),
                    'status'                : self.preauth_status,
                    'status_message'        : message,
                    'preauth_response'      : preauth_response,
                    }
            return preauth_response

        # Check if authentication is disabled.
        if not logout and not self.user.is_admin():
            auth_disabled = False
            # Make sure authentication of our site is not disabled.
            my_site = backend.get_object(object_type="site",
                                        uuid=config.site_uuid)
            if not my_site.auth_enabled:
                auth_disabled = True
                status_message = _("Authentication disabled for this site: {realm}/{site}")
                status_message = status_message.format(realm=my_site.realm, site=my_site.name)

            # Make sure authentication with users realm is not disabled.
            if not auth_disabled:
                user_realm = backend.get_object(object_type="realm",
                                                uuid=self.user.realm_uuid)
                if not user_realm.auth_enabled:
                    auth_disabled = True
                    status_message = _("Authentication with realm is disabled: {realm}")
                    status_message = status_message.format(realm=user_realm.name)

            # Make sure authentication with users site is not disabled.
            if not auth_disabled:
                user_site = backend.get_object(object_type="site",
                                            uuid=self.user.site_uuid)
                if not user_site.auth_enabled:
                    auth_disabled = True
                    status_message = _("Authentication with site is disabled: {realm}/{site}")
                    status_message = status_message.format(realm=user_site.realm, site=user_site.name)

            if auth_disabled:
                self.preauth_status = False
                preauth_response = {
                        'realm'                 : config.realm,
                        'site'                  : config.site,
                        'time'                  : time.time(),
                        'status'                : self.preauth_status,
                        'status_message'        : status_message,
                        'preauth_response'      : preauth_response,
                        }
                log_msg = status_message
                self.logger.warning(log_msg)
                return preauth_response

        # If peer requested JWT authentication we need to generate a challenge
        # to send in response.
        if jwt_auth:
            log_msg = _("Peer wants JWT authentication.", log=True)[1]
            self.logger.debug(log_msg)
            preauth_response = self.gen_jwt_auth_response(self.user,
                                                    login,
                                                    preauth_response)
            return preauth_response

        self.set_sotp_signing(share)

        # If we do not need to check for valid user tokens we are done.
        if not need_token:
            self.preauth_status = True
            preauth_response = {
                    'realm'                 : config.realm,
                    'site'                  : config.site,
                    'time'                  : time.time(),
                    'status'                : self.preauth_status,
                    'status_message'        : "Ready for user authentication",
                    'preauth_response'      : preauth_response,
                    'sotp_signing'          : self.sotp_signing,
                    'valid_auth_types'      : [],
                    }
            return preauth_response

        if self.require_auth == "host":
            self.preauth_status = True
            return

        # Get user tokens valid for our access group.
        log_msg = _("Selecting valid tokens for accessgroup/user: {access_group}/{user}", log=True)[1]
        log_msg = log_msg.format(access_group=self.access_group, user=self.user.name)
        self.logger.debug(log_msg)

        # Get all valid tokens for the given access group.
        valid_user_tokens = self.get_valid_tokens(user=self.user, login=login)

        # Build dict with possible tokens to authenticate.
        verify_tokens = {}
        clear_text_token_found = False
        for token in valid_user_tokens:
            # Make sure we resolve token links.
            if token.destination_token and token.dst_token:
                self.src_tokens[token.dst_token.uuid] = token
                verify_token = token.dst_token
            else:
                verify_token = token

            # Add token
            verify_tokens[verify_token.uuid] = {
                                            'token' : verify_token,
                                            '2f'    : False,
                                            }

            # Check if a second factor token is enabled.
            if verify_token.second_factor_token_enabled:
                try:
                    sftoken = verify_token.get_sftoken()
                    verify_tokens[sftoken.uuid] = {
                                                'token'     : sftoken,
                                                '2f'        : True,
                                                'fftoken'   : verify_token,
                                                }
                except Exception as e:
                    log_msg = _("Unable to load second factor token of '{token_path}': {error}", log=True)[1]
                    log_msg = log_msg.format(token_path=verify_token.rel_path, error=e)
                    self.logger.critical(log_msg)
            if verify_token.send_password:
                clear_text_token_found = True
            if verify_token.temp_password_hash:
                clear_text_token_found = True

        # Get smartcard options.
        token_options = {}
        verify_token = None
        for uuid in verify_tokens:
            verify_token = verify_tokens[uuid]['token']
            is_2f_token = verify_tokens[uuid]['2f']
            if verify_token.pass_type != "smartcard":
                continue
            try:
                smartcard_server_handler = config.get_smartcard_handler(verify_token.token_type)[1]
            except NotRegistered:
                continue
            smartcard_server_handler = smartcard_server_handler()
            # A handler that binds its challenge to the session key
            # (protocols/utils.bind_challenge) is not offered without one, rather
            # than asking for a signature we could not verify.
            if getattr(smartcard_server_handler, "binds_challenge", False):
                if not self.session_key:
                    continue
            try:
                token_opts = smartcard_server_handler.handle_preauth(token=verify_token)
            except Exception as e:
                log_msg = _("Smarcard handler failed: {token}: {error}", log=True)[1]
                log_msg = log_msg.format(token=verify_token, error=e)
                self.logger.warning(log_msg)
                continue
            try:
                pass_required = token_opts['pass_required']
            except KeyError:
                pass_required = False
            if is_2f_token:
                fftoken = verify_tokens[uuid]['fftoken']
                if fftoken.pass_type == "otp" \
                or fftoken.pass_type == "static":
                    pass_required = True
            try:
                self.token_challenges[verify_token.rel_path] = token_opts['challenge']
            except KeyError:
                pass
            token_opts['pass_required'] = pass_required
            token_opts['is_2f_token'] = is_2f_token
            token_options[verify_token.rel_path] = token_opts
            self.smartcard_handlers[verify_token.rel_path] = smartcard_server_handler
            log_msg = _("Got valid smartcard type '{token_type}' from token: {token_path}", log=True)[1]
            log_msg = log_msg.format(token_type=verify_token.token_type, token_path=verify_token.rel_path)
            self.logger.debug(log_msg)

        # Get ssh public keys from valid tokens.
        ssh_public_keys = []
        for uuid in verify_tokens:
            verify_token = verify_tokens[uuid]['token']
            ssh_public_key = getattr(verify_token, "ssh_public_key", None)
            if not ssh_public_key:
                continue
            ssh_public_keys.append(ssh_public_key)

        if verify_token:
            self.preauth_status = True
            # Get users agent script.
            if self.user.agent_script:
                x = backend.get_object(object_type="script",
                                    uuid=self.user.agent_script)
                agent_script = decode(x.script, "base64")
                agent_script_uuid = x.uuid
                agent_script_path = x.rel_path
                agent_script_options = self.user.agent_script_options.copy()
                agent_script_signs = x.signatures.copy()
            else:
                agent_script = None
                agent_script_uuid = None
                agent_script_path = None
                agent_script_options = None
                agent_script_signs = None

            preauth_response = {
                    'realm'                 : config.realm,
                    'site'                  : config.site,
                    'time'                  : time.time(),
                    'status'                : self.preauth_status,
                    'status_message'        : "Valid user tokens found",
                    'preauth_response'      : preauth_response,
                    'sotp_signing'          : self.sotp_signing,
                    'token_options'         : token_options,
                    'ssh_public_keys'       : ssh_public_keys,
                    'clear_text_token_found': clear_text_token_found,
                    'agent_script'          : agent_script,
                    'agent_script_uuid'     : agent_script_uuid,
                    'agent_script_path'     : agent_script_path,
                    'agent_script_options'  : agent_script_options,
                    'agent_script_signs'    : agent_script_signs,
                    }

        else:
            self.preauth_status = False
            message, log_msg = _("No token found to authenticate user", log=True)
            preauth_response = {
                    'realm'                 : config.realm,
                    'site'                  : config.site,
                    'time'                  : time.time(),
                    'status'                : self.preauth_status,
                    'status_message'        : message,
                    'preauth_response'      : preauth_response,
                    }
            self.logger.warning(log_msg)

        return preauth_response

    def gen_jwt_auth_response(self, user, login, preauth_response, redirect=False):
        # Generate JWT challenge. We use a signed JWT with the username
        # of the authenticating user and our realm/site as payload. This way
        # we can make sure that OTPmeClient() send a JWT only to the site
        # it belongs to. We also add the accessgroup this JWT should be
        # valid for. This will be checked by our AuthHandler().
        if login:
            jwt_reason = "REALM_LOGIN"
        else:
            jwt_reason = "REALM_AUTH"

        status = "jwt_auth"
        if redirect:
            status = "redirect_auth"

        challenge = stuff.gen_secret(len=32)
        jwt_data = {
                    'user'          : user.name,
                    'realm'         : config.realm,
                    'site'          : config.site,
                    'accessgroup'   : self.access_group,
                    'reason'        : jwt_reason,
                    'challenge'     : challenge,
                }
        log_msg = _("Generating redirect challenge...", log=True)[1]
        self.logger.debug(log_msg)
        self.redirect_challenge = jwt.encode(payload=jwt_data,
                                            key=self.site_key,
                                            algorithm='RS256')
        self.preauth_status = True
        preauth_response = {
                'status'                : status,
                'realm'                 : config.realm,
                'site'                  : config.site,
                'time'                  : time.time(),
                'auth_realm'            : user.realm,
                'auth_site'             : user.site,
                'auth_challenge'        : self.redirect_challenge,
                'status_message'        : "Authentication redirect",
                'preauth_response'      : preauth_response,
                }
        return preauth_response

    def get_client_by_ip(self, realm, site, client_ip):
        """ Gets client by IP. """
        client_result = backend.search(object_type="client",
                                    attribute="address",
                                    value=client_ip,
                                    return_type="instance")
        if not client_result:
            return
        return client_result

    def get_access_group(self, client=None, client_ip=None, host=None):
        """ Try to get accessgroup from client. """
        if host:
            return config.realm_access_group

        if client:
            # Create client instance for the client of this request.
            auth_client = backend.get_object(object_type="client",
                                            realm=config.realm,
                                            site=config.site,
                                            name=client,
                                            run_policies=True,
                                            _no_func_cache=True)

        # If client is not set in this request but client_ip is set try to find
        # client by IP.
        if client_ip:
            log_msg = _("Request contains no client name but a client IP. Trying to find client name by IP.", log=True)[1]
            self.logger.debug(log_msg)
            # Try to get client name by IP.
            found_clients = self.get_client_by_ip(self.user.realm,
                                                self.user.site,
                                                client_ip)
            if len(found_clients) > 1:
                msg, log_msg = _("More than one client has configured IP '{client_ip}': {clients}", log=True)
                msg = msg.format(client_ip=client_ip, clients=', '.join(found_clients))
                log_msg = log_msg.format(client_ip=client_ip, clients=', '.join(found_clients))
                self.logger.warning(log_msg)
                log_msg = _("If you have clients that send requests without a client name (e.g. NAS-ID for radius) you can map a client name to this clients by adding the correspondig IP to the client config. But only to one client!", log=True)[1]
                self.logger.warning(log_msg)
                raise OTPmeException(msg)

            if len(found_clients) == 0:
                msg, log_msg = _("Cannot find client of this request. Authentication will fail.", log=True)
                self.logger.warning(log_msg)
                raise OTPmeException(msg)

            # If we found exactly one client for this IP we can set it.
            auth_client = found_clients[0]
            # Create client instance for the client of this request.
            auth_client = backend.get_object(object_type="client",
                                            realm=config.realm,
                                            site=config.site,
                                            name=auth_client,
                                            run_policies=True,
                                            _no_func_cache=True)
            log_msg = _("Found client '{client_name}' via IP '{client_ip}'.", log=True)[1]
            log_msg = log_msg.format(client_name=auth_client.name, client_ip=client_ip)
            self.logger.debug(log_msg)

        # If client is not enabled authentication must fail.
        if not auth_client.enabled:
            msg, log_msg = _("Client '{client}' is disabled.", log=True)
            msg = msg.format(client=self.client)
            log_msg = log_msg.format(client=self.client)
            self.logger.warning(log_msg)
            raise OTPmeException(msg)

        # Try to get access_group of the client.
        access_group = auth_client.access_group
        if not access_group:
            log_msg = _("Got no accessgroup from client config. Authentication will fail.", log=True)[1]
            self.logger.warning(log_msg)
            raise OTPmeException(log_msg)

        log_msg = _("Got accessgroup '{access_group}' from client config.", log=True)[1]
        self.logger.debug(log_msg)

        return access_group

    def get_peer_from_cert(self):
        """ Try to find OTPme object from peer infos. """
        if not self.client_cn:
            log_msg = _("Uuuuuh, we got no peer name (SSL certificate). This should never happen. :(", log=True)[1]
            self.logger.critical(log_msg)
            raise CertVerifyFailed("AUTH_CLIENT_CERT_MISSING")

        # Try to get peer name etc.
        try:
            peer_fqdn = self.client_cn
            peer_name = peer_fqdn.split(".")[0]
            peer_site = ".".join(reversed(peer_fqdn.split(".")[1:-2]))
            peer_realm = ".".join(peer_fqdn.split(".")[-2:])
        except Exception:
            log_msg = _("Got invalid client cert CN from client: {self.client_cn}", log=True)[1]
            self.logger.warning(log_msg)
            raise CertVerifyFailed("AUTH_INVALID_CERT_CN") from None

        # Try to find OTPme object of peer.
        for x in ['node', 'host']:
            result = backend.search(realm=peer_realm,
                                    site=peer_site,
                                    attribute="name",
                                    value=peer_name,
                                    object_type=x,
                                    return_type="instance")
            if result:
                peer = result[0]
                if peer.fqdn == self.client_cn:
                    return peer

        return None

    def get_valid_tokens(self, user, token_type=None, login=False, pass_type=None):
        """
        Get tokens that could be used to authenticate the user for the given
        access group.
        """
        # Get auth accessgroup.
        auth_group = backend.get_object(object_type="accessgroup",
                                        realm=config.realm,
                                        site=config.site,
                                        name=self.access_group,
                                        run_policies=True,
                                        _no_func_cache=True)
        # Get possible user auth tokens
        valid_tokens = user.get_tokens(token_type=token_type,
                                        pass_type=pass_type,
                                        access_group=auth_group,
                                        host=self.peer,
                                        return_type="instance",
                                        quiet=True)
        if not login:
            return valid_tokens

        if not self.authorize_host:
            return valid_tokens

        if not self.peer.logins_limited:
            return valid_tokens

        if self.user.is_admin():
            return valid_tokens

        # Get tokens valid for login host/node.
        valid_peer_tokens = self.peer.get_tokens(user_uuid=user.uuid,
                                                include_roles=True,
                                                return_type="instance")
        # Remove invalid tokens from list.
        for token in list(valid_tokens):
            if token in valid_peer_tokens:
                continue
            valid_tokens.remove(token)

        return valid_tokens

    def get_valid_ssh_token(self, user, ssh_auth_key):
        """ Check if we can find a valid SSH login token of the given user. """
        token = None
        verify_token = None
        valid_user_tokens = self.get_valid_tokens(user=user)
        for _token in valid_user_tokens:
            # Make sure we use linked token if needed.
            if _token.destination_token:
                _verify_token = _token.dst_token
            else:
                _verify_token = _token
            ssh_public_key = getattr(_verify_token, "ssh_public_key", None)
            if ssh_public_key != ssh_auth_key:
                continue
            # Set found token and stop searching.
            verify_token = _verify_token
            token = _token
            break

        return token, verify_token

    def authenticate_host(self, command, command_args):
        """ Authenticate host/node. """
        # A daemon that takes clients outside of OTPme (require_host
        # False, as backupd) has no peer for a client it does not know.
        # Such a client cannot authenticate as a host: say so, instead
        # of failing on self.peer.fqdn ("'NoneType' object has no
        # attribute 'fqdn'").
        if self.peer is None:
            log_msg = _("Host authentication from unknown node/host: {client_cn}", log=True)[1]
            log_msg = log_msg.format(client_cn=self.client_cn)
            self.logger.warning(log_msg)
            raise OTPmeException("AUTH_UNKNOWN_HOST")
        if self.peer_challenge:
            try:
                peer_response = command_args['client_response']
            except Exception:
                log_msg = _("Invalid auth command: Missing peer challenge", log=True)[1]
                self.logger.warning(log_msg)
                raise OTPmeException("AUTH_INVALID_REQUEST") from None

            try:
                status = self.peer.verify_challenge(self.peer_challenge,
                                                    peer_response)
            except Exception as e:
                log_msg = _("Error verifying peer challenge: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                raise OTPmeException("AUTH_INVALID_REQUEST") from e

            if not status:
                log_msg = _("Failed to verify peer challenge.", log=True)[1]
                self.logger.warning(log_msg)
                raise OTPmeException("AUTH_FAILED")

            # What the protocol handler wants on top of the host key.
            try:
                self._host_auth_check(command_args)
            except Exception as e:
                log_msg = _("Host auth check failed: {peer_name}: {error}", log=True)[1]
                log_msg = log_msg.format(peer_name=self.peer.name, error=e)
                self.logger.warning(log_msg)
                raise OTPmeException("AUTH_FAILED") from e

            log_msg = _("Peer response verification successful: {peer_name}", log=True)[1]
            log_msg = log_msg.format(peer_name=self.peer.name)
            if config.debug_level("host_auth") > 0:
                self.logger.debug(log_msg)

            self.authenticated = True
            response = "Host authentication successful."
            return response

        # Verify peer certificate (only on the first request, before we
        # have generated the peer challenge).
        if self.peer.fqdn != self.client_cn:
            log_msg = _("Peer certificate CN '{client_cn}' does not match FQDN of {peer_type}: {peer_fqdn}", log=True)[1]
            log_msg = log_msg.format(client_cn=self.client_cn, peer_type=self.peer.type, peer_fqdn=self.peer.fqdn)
            self.logger.warning(log_msg)
            # msg was never set here: the refusal came as a NameError.
            raise OTPmeException("AUTH_FAILED")

        if config.debug_level("host_auth") > 0:
            log_msg = _("Verified peer certificate CN: {peer_fqdn}", log=True)[1]
            log_msg = log_msg.format(peer_fqdn=self.peer.fqdn)
            self.logger.debug(log_msg)

        # Set proctitle to contain peer name. Not with connections in
        # threads: the title is the one of the whole process.
        if config.proc_mode == "multiprocessing":
            peer_type = self.peer.type[0].upper() + self.peer.type[1:].lower()
            new_proctitle = f"{self.proctitle} {peer_type}: {self.peer.name}"
            setproctitle.setproctitle(new_proctitle)

        # In debug mode its handy to have node name included in loglines.
        if config.debug_enabled or config.loglevel == "DEBUG":
            log_banner = f"{config.log_name}:{self.peer.name}:"
            self.logger = log.setup_logger(banner=log_banner, pid=True,
                                            existing_logger=config.logger)

        # Get server challenge to be signed by us.
        try:
            server_challenge = command_args['server_challenge']
        except Exception:
            log_msg = _("Invalid auth command: Missing server challenge", log=True)[1]
            self.logger.warning(log_msg)
            raise OTPmeException("AUTH_INVALID_REQUEST") from None

        # Generate client challenge to be send to peer.
        self.peer_challenge = self.peer.gen_challenge()

        # Sign server challenge.
        my_host = self._get_host()
        server_response = my_host.sign_challenge(server_challenge)

        response = {
                'client_challenge'  : self.peer_challenge,
                'server_response'   : server_response,
                }

        return response

    def get_offline_tokens_config(self, tokens, peer_config_versions,
        login_host):
        """ The offline configs of <tokens>, (token, second factor usage)
        each, in the versions the code of the login host reads.

        get_offline_config() gives the config as this node has it in
        memory, in the versions of its code. A host with older code
        stored it and could not load it again: its hostd failed with
        "Object config is newer than this code". So it is taken down as
        the sync does (see OTPmeObject.downgrade_sync_config()). An
        empty list when one of them cannot be: the login goes on
        without offline tokens, rather than with one the host cannot
        load.
        """
        offline_tokens = []
        for token, second_factor_usage in tokens:
            if second_factor_usage:
                object_config = token.get_offline_config(second_factor_usage=True)
            else:
                object_config = token.get_offline_config()
            try:
                token.downgrade_sync_config(object_config,
                                            peer_config_versions)
            except ConfigDowngradeFailed as e:
                log_msg = _("Not sending offline tokens, the code of the login host is too old for them: {host}: {oid}: {error}", log=True)[1]
                log_msg = log_msg.format(host=login_host, oid=token.oid,
                                        error=e)
                self.logger.warning(log_msg)
                return []
            object_config['OID'] = token.oid.full_oid
            offline_tokens.append(object_config)
        return offline_tokens

    def authenticate_user(self, command, command_args):
        """ Authenticate user. """
        # Indicates if authentication was successful.
        auth_status = False
        # Indicates realm login/logout.
        realm_login = False
        realm_logout = False
        # Indicates a screen unlock request.
        auth_unlock = False

        username = None
        password = None

        login_host = "unknown"
        login_host_ip = "unknown"
        login_host_type = None

        # Try to get client infos from where the users connects/logs in
        # (e.g. host, node etc.)
        if self.client:
            login_host_ip = self.client

        if self.client_cn:
            login_host = self.client_cn.split(".")[0]
        else:
            login_host = self.client

        # Set login_host_type from peer.
        if self.peer:
            login_host_type = self.peer.type

        # Check if we should do a realm login.
        if command == "auth_login":
            if self.name != "authd":
                msg = (_("Please connect to otpme-authd for realm logins."))
                raise OTPmeException(msg)
            realm_login = True
            self.access_group = config.realm_access_group

       # Check if we should handle a screen unlock request (e.g. no policy
       # check).
        if command == "auth_unlock":
            if self.name != "authd":
                msg = (_("Please connect to otpme-authd for unlock requests."))
                raise OTPmeException(msg)
            auth_unlock = True
            self.access_group = config.realm_access_group

        # Check if we should do a realm logout.
        if command == "auth_logout":
            if self.name != "authd":
                msg = (_("Please connect to otpme-authd for realm logout."))
                raise OTPmeException(msg)
            realm_logout = True
            self.access_group = config.realm_access_group

        # Try to get auth client.
        try:
            client = command_args.pop('client')
        except Exception:
            client = None

        # Try to get username.
        try:
            username = command_args.pop('username')
        except Exception:
            log_msg = _("Got incomplete command from client: {client}: Missing username", log=True)[1]
            log_msg = log_msg.format(client=self.client)
            self.logger.warning(log_msg)
            raise OTPmeException("AUTH_INCOMPLETE_COMMAND") from None

        # Check if user exists.
        if not self.user:
            log_msg = _("Login failed.", log=True)[1]
            self.logger.warning(log_msg)
            raise OTPmeException("AUTH_FAILED")

        # If we are called from a daemon set proctitle to contain username.
        if not config.use_api:
            # Set process title.
            if config.proc_mode == "multiprocessing":
                new_proctitle = f"{self.proctitle} User: {username}"
                setproctitle.setproctitle(new_proctitle)
            # In debug mode its handy to have username included in loglines.
            if config.debug_enabled or config.loglevel == "DEBUG":
                log_banner = f"{config.log_name}:{username}:"
                self.logger = log.setup_logger(banner=log_banner, pid=True,
                                                existing_logger=config.logger)
        try:
            auth_type = command_args.pop('auth_type')
        except KeyError as err:
            msg = "Missing auth type in request."
            raise OTPmeException(msg) from err

        # Try to get password from command args (e.g. password auth fallback if
        # no SSH public key has matched).
        try:
            password = command_args.pop('password')
        except Exception:
            pass

        # Try to get challenge from command args.
        try:
            challenge = command_args.pop('challenge')
        except Exception:
            challenge = None

        # Try to get response from command args.
        try:
            response = command_args.pop('response')
        except Exception:
            response = None

        try:
            login_interface = command_args.pop('login_interface')
        except KeyError:
            login_interface = None

        try:
            replace_sessions = command_args.pop('replace_sessions')
        except KeyError:
            replace_sessions = False

        try:
            client_offline_enc_type = command_args.pop('client_offline_enc_type')
        except KeyError:
            client_offline_enc_type = None

        try:
            reneg = command_args.pop('reneg')
        except KeyError:
            reneg = False

        try:
            reneg_salt = command_args.pop('reneg_salt')
        except KeyError:
            reneg_salt = None

        try:
            rsp_hash_type = command_args.pop('rsp_hash_type')
        except KeyError:
            rsp_hash_type = None

        try:
            rsp_kex_offer = command_args.pop('rsp_kex_offer')
        except KeyError:
            rsp_kex_offer = None

        # The config versions the code of the login host reads, for the
        # offline tokens (see get_offline_tokens_config()). A host from
        # before it sent them gets version 1 of everything.
        try:
            peer_config_versions = command_args.pop('config_versions') or {}
        except KeyError:
            peer_config_versions = {}

        try:
            redirect_response = command_args.pop('redirect_response')
        except KeyError:
            redirect_response = None

        try:
            jwt_challenge = command_args.pop('jwt_challenge')
        except KeyError:
            jwt_challenge = None

        # Try to get SSH auth key.
        try:
            ssh_auth_key = command_args.pop('ssh_auth_key')
        except KeyError:
            ssh_auth_key = None

        # Authorize host? Popped either way, it is no argument of the command.
        try:
            authorize_host = command_args.pop('authorize_host')
        except Exception:
            pass
        else:
            if self.check_host_logins:
                self.authorize_host = authorize_host

        # Share to auth for.
        try:
            share = command_args.pop('share')
        except KeyError:
            share = None

        # The share of the auth request decides if the SOTP has to be
        # signed. Not the one from preauth: the client could have done
        # its preauth without a share (or with one that does not
        # require signing) and authenticate for a protected share.
        self.set_sotp_signing(share)

        # Try to get SOTP signature.
        try:
            sotp_signature = command_args.pop('sotp_signature')
        except KeyError as err:
            if self.sotp_signing:
                msg = "Missing SOTP signature in request."
                raise OTPmeException(msg) from err
            sotp_signature = None

        # Handle SOTP signing.
        if self.sotp_signing:
            if not password:
                msg = _("Missing SOTP in request.")
                raise OTPmeException(msg)
            # Decode SOTP signature.
            try:
                sotp_signature = decode(sotp_signature, "base64")
            except Exception as e:
                msg = _("Unable to decode SOTP signature: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e
            # Load user public key. It has to come from the share (or
            # accessgroup) and not from the user object: an attacker
            # with access to the nodes of the users site could swap the
            # key there.
            sign_public_key = self.sotp_sign_object.get_sign_public_key(self.user.uuid)
            if not sign_public_key:
                msg = _("Missing sign public key of user: {user}: {sign_object}")
                msg = msg.format(user=self.user.name, sign_object=self.sotp_sign_object.oid)
                raise OTPmeException(msg)
            try:
                key = decode(sign_public_key, "base64")
                key = encryption.load_public_key(key)
            except Exception as e:
                msg = _("Unable to load user public key: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e
            # Verify signature. It is over the SOTP bound to this
            # connection: a node could pass on a signature of the bare
            # SOTP to any other node of the site. bind_challenge() raises
            # without a session key.
            try:
                sign_data = bind_challenge(password, self.session_key)
                verify_status = key.verify(sotp_signature, sign_data)
            except Exception as e:
                msg = _("Invalid SOTP signature: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e
            if not verify_status:
                msg = _("SOTP signature verification failed.")
                raise OTPmeException(msg)
            log_msg = _("SOTP signature verification successful: {user}: {sign_object}", log=True)[1]
            log_msg = log_msg.format(user=self.user.name, sign_object=self.sotp_sign_object.oid)
            self.logger.info(log_msg)

        # Set auth_mode.
        auth_mode = "auto"
        try:
            smartcard_data = command_args.pop('smartcard_data')
        except KeyError:
            smartcard_data = None
        if smartcard_data:
            try:
                is_2f_token = smartcard_data['is_2f_token']
            except KeyError:
                is_2f_token = False
            try:
                smartcard_token_rel_path = smartcard_data['token_rel_path']
            except KeyError as err:
                msg = "Missing token_rel_path in smartcard data."
                raise OTPmeException(msg) from err
            try:
                smartcard_server_handler = self.smartcard_handlers[smartcard_token_rel_path]
            except Exception:
                msg, log_msg = _("Client sent smartcard data for unknown token.", log=True)
                self.logger.warning(log_msg)
                raise OTPmeException(msg) from None
            # A handler that binds its challenge to the session key and
            # keeps it in its own state (fido2) binds it there.
            prepare_args = {}
            if getattr(smartcard_server_handler, "binds_challenge", False):
                prepare_args['session_key'] = self.session_key
            try:
                smartcard_data = smartcard_server_handler.prepare_authentication(smartcard_data,
                                                                                **prepare_args)
            except Exception as e:
                log_msg = _("Smartcard handler exception: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                config.raise_exception()
                raise OTPmeException("SMARTCARD_HANLDER_EXCEPTION") from e
            try:
                smartcard_challenge = smartcard_data['challenge']
            except KeyError:
                smartcard_challenge = None
            if smartcard_challenge:
                if not self.token_challenges:
                    msg = "Got invalid challenge"
                    raise OTPmeException(msg)
                challenge_valid = False
                for token_rel_path in self.token_challenges:
                    x_challenge = self.token_challenges[token_rel_path]
                    if x_challenge == smartcard_challenge:
                        challenge_valid = True
                        break
                if not challenge_valid:
                    msg = "Got invalid challenge"
                    raise OTPmeException(msg)
                if getattr(smartcard_server_handler, "binds_challenge", False):
                    # The signature is over the challenge plus this
                    # connection, and so is what we verify.
                    smartcard_data = dict(smartcard_data)
                    smartcard_data['challenge'] = bind_challenge(smartcard_challenge,
                                                                self.session_key)
            if is_2f_token:
                if not password:
                    return passauth(message_id="password", prompt="Password/OTP:")
            else:
                verify_token_result = backend.search(object_type="token",
                                                    attribute="rel_path",
                                                    value=smartcard_token_rel_path,
                                                    return_type="instance")
                if not verify_token_result:
                    msg = _("Unknown smartcard token: {token_path}")
                    msg = msg.format(token_path=smartcard_token_rel_path)
                    raise OTPmeException(msg)
                self.token = verify_token_result[0]
            auth_mode = "smartcard"
            auth_type = auth_mode
        elif auth_type == "clear-text":
            if not password:
                return passauth(message_id="password", prompt="Password/OTP:")

        elif auth_type == "ssh":
            # Without a session key there is nothing to bind the
            # challenge to, and an unbound signature is good at any
            # other server too (protocols/utils.bind_challenge). So we do not
            # even ask for one, instead of asking and failing to verify
            # it below.
            if not self.session_key:
                msg = "SSH authentication needs an encrypted session."
                raise OTPmeException(msg)
            log_msg = _("Selecting SSH token for user: {user}", log=True)[1]
            log_msg = log_msg.format(user=self.user.name)
            self.logger.debug(log_msg)
            # Try to get valid SSH token of the user.
            token, \
            verify_token = self.get_valid_ssh_token(user=self.user,
                                                    ssh_auth_key=ssh_auth_key)
            if not token:
                msg = "Unable to find SSH token for given public key."
                raise OTPmeException(msg)
            try:
                token_challenge = self.token_challenges[verify_token.rel_path]
            except KeyError:
                token_challenge = None
            if not token_challenge:
                log_msg = _("Doing {auth_type} authentication.", log=True)[1]
                log_msg = log_msg.format(auth_type=auth_type)
                self.logger.debug(log_msg)
                # Set challenge and token for this request.
                token_challenge = verify_token.gen_challenge()
                self.token_challenges[verify_token.rel_path] = token_challenge
            if not self.token:
                self.token = token
            # If we have no response yet request it.
            if not response:
                return sshauth(message_id="response", challenge=token_challenge)

        if command_args:
            log_msg = _("Got unknown command args: {args}", log=True)[1]
            log_msg = log_msg.format(args=list(command_args.keys()))
            self.logger.warning(log_msg)

        if challenge:
            if not self.token_challenges:
                msg = "Got invalid challenge"
                raise OTPmeException(msg)
            challenge_valid = False
            for token_rel_path in self.token_challenges:
                x_challenge = self.token_challenges[token_rel_path]
                if x_challenge == challenge:
                    challenge_valid = True
                    break
            if not challenge_valid:
                msg = "Got invalid challenge"
                raise OTPmeException(msg)

        if self.token:
            try:
                self.src_token = self.src_tokens[self.token.uuid]
            except KeyError:
                pass

        # If we got a password try to auth user.
        if auth_type == "clear-text" or auth_type == "jwt":
            # Verify JWT or clear-text request.
            try:
                auth_response = self.user.authenticate(auth_mode=auth_mode,
                                        auth_type=auth_type,
                                        client=client,
                                        peer=self.peer,
                                        realm_login=realm_login,
                                        realm_logout=realm_logout,
                                        authorize_host=self.authorize_host,
                                        unlock=auth_unlock,
                                        access_group=self.access_group,
                                        share=share,
                                        check_sotp=self.allow_sotp_auth,
                                        require_sotp_auth=self.require_sotp_auth,
                                        sotp_ag_auth=self.sotp_ag_auth,
                                        host_type=login_host_type,
                                        host=login_host,
                                        host_ip=login_host_ip,
                                        redirect_challenge=self.redirect_challenge,
                                        jwt_challenge=jwt_challenge,
                                        redirect_response=redirect_response,
                                        rsp_kex_offer=rsp_kex_offer,
                                        rsp_hash_type=rsp_hash_type,
                                        allow_sotp_reuse=self.allow_sotp_reuse,
                                        reneg=reneg,
                                        client_offline_enc_type=client_offline_enc_type,
                                        replace_sessions=replace_sessions,
                                        login_interface=login_interface,
                                        reneg_salt=reneg_salt,
                                        password=password,
                                        verify_host=self.verify_host)
            except OTPmeException:
                raise
            except Exception as e:
                config.raise_exception()
                log_msg = _("Error running User().authenticate(): {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg, exc_info=True)
                raise OTPmeException(_("Internal error while authenticating user.")) from e
            # Get auth status from response.
            auth_status = auth_response['status']
        else:
            if auth_type == "ssh":
                # The response was signed over the challenge plus this
                # connection, and so is what we verify.
                challenge = bind_challenge(challenge, self.session_key)
            # Try to authenticate user.
            try:
                auth_response = self.user.authenticate(auth_mode=auth_mode,
                                        auth_type=auth_type,
                                        client=client,
                                        peer=self.peer,
                                        realm_login=realm_login,
                                        realm_logout=realm_logout,
                                        authorize_host=self.authorize_host,
                                        unlock=auth_unlock,
                                        access_group=self.access_group,
                                        share=share,
                                        check_sotp=self.allow_sotp_auth,
                                        require_sotp_auth=self.require_sotp_auth,
                                        sotp_ag_auth=self.sotp_ag_auth,
                                        user_token=self.token,
                                        src_token=self.src_token,
                                        challenge=challenge,
                                        response=response,
                                        smartcard_data=smartcard_data,
                                        host_type=login_host_type,
                                        host=login_host,
                                        host_ip=login_host_ip,
                                        verify_host=self.verify_host,
                                        jwt_challenge=jwt_challenge,
                                        rsp_kex_offer=rsp_kex_offer,
                                        rsp_hash_type=rsp_hash_type,
                                        reneg=reneg,
                                        allow_sotp_reuse=self.allow_sotp_reuse,
                                        reneg_salt=reneg_salt,
                                        client_offline_enc_type=client_offline_enc_type,
                                        replace_sessions=replace_sessions,
                                        login_interface=login_interface,
                                        password=password)
            except OTPmeException:
                raise
            except Exception as e:
                config.raise_exception()
                log_msg = _("Error running User().authenticate(): {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg, exc_info=True)
                raise OTPmeException("Internal error while authenticating user.") from e
            # Get auth status from response.
            auth_status = auth_response['status']

        if auth_status:
            # Get auth token from response.
            auth_token = auth_response.pop('token')
            # Make sure we use destination token for linked tokens.
            if auth_token.destination_token:
                verify_token = auth_token.dst_token
            else:
                verify_token = auth_token
            # Set auth session.
            try:
                config.auth_session = auth_response['session']
            except KeyError:
                pass
            # Set auth share.
            try:
                self.auth_share = auth_response['share']
            except KeyError:
                pass
            # Set connection status to authenticated.
            self.authenticated = True
            # Set auth token in config module (e.g. used to check ACLs).
            config.auth_token = auth_token
            # Set auth user in config module (e.g. used to get user auto-sign
            # setting).
            config.auth_user = self.user
            # Set username of authenticated user.
            self.username = username

        # Set auth response type.
        auth_response['type'] = "auth"

        try:
            temp_pass_auth = auth_response['temp_pass_auth']
        except Exception:
            temp_pass_auth = False

        # Set login token also for auth requests (e.g. ldap server authentication).
        if auth_status:
            auth_response['login_token_uuid'] = auth_token.uuid

        # The key for the used OTPs and counters of the offline tokens.
        # It goes with them, sealed, or not at all: it is of use only to
        # whoever stores them, and that is root on the host.
        offline_data_key = auth_response.pop('offline_data_key', None)

        # For realm logins we return RSP, offline tokens etc.
        if auth_status and realm_login:
            offline_tokens = []
            # Add offline tokens to response if enabled.
            if auth_token.allow_offline \
            and verify_token.allow_offline \
            and not temp_pass_auth:
                tokens = [(auth_token, False)]
                # Check if a second factor token is enabled.
                second_factor_token = None
                if verify_token.second_factor_token_enabled:
                    try:
                        second_factor_token = verify_token.get_sftoken()
                    except Exception as e:
                        log_msg = _("Unable to load second factor token of '{token_path}': {error}", log=True)[1]
                        log_msg = log_msg.format(token_path=verify_token.rel_path, error=e)
                        self.logger.critical(log_msg)
                if second_factor_token:
                    tokens.append((second_factor_token, True))
                offline_tokens = self.get_offline_tokens_config(tokens,
                                                    peer_config_versions,
                                                    login_host)

            # Sealed for the host the login comes from, see offline_seal.
            # The process that logged in may be the user's (a screen
            # unlock, otpme-tool login), and only root on the host may
            # have them. A peer without a public key gets none.
            sealed_offline_tokens = None
            if offline_tokens:
                peer_public_key = None
                if self.peer:
                    peer_public_key = getattr(self.peer, "public_key", None)
                if peer_public_key:
                    from otpme.lib import offline_seal
                    sealed_offline_tokens = offline_seal.seal({
                                    'offline_tokens'    : offline_tokens,
                                    'offline_data_key'  : offline_data_key,
                                    }, peer_public_key)
                else:
                    log_msg = _("Not sending offline tokens: no public key of the login host: {host}", log=True)[1]
                    log_msg = log_msg.format(host=login_host)
                    self.logger.warning(log_msg)

            keep_session = False
            if auth_token.keep_session and verify_token.keep_session:
                keep_session = True

            # Add offline tokens etc. to auth response.
            auth_response['login_token'] = auth_token.rel_path
            auth_response['login_token_type'] = verify_token.token_type
            auth_response['login_pass_type'] = verify_token.pass_type
            auth_response['offline_tokens'] = sealed_offline_tokens
            auth_response['keep_session'] = keep_session

        # Print authentication timings.
        if config.print_timing_results:
            from otpme.lib import debug
            debug.print_timing_result(print_status=True)

        return auth_response

    def decode_request(self, *args, **kwargs):
        return decode_request(*args, **kwargs)

    def send_keepalive(self, interval=KEEPALIVE_INTERVAL):
        """ Tell the client that we are still working on its request.

        For commands that take minutes or hours. Without a word in
        between, the read timeout of the client would have to outlast
        the slowest repository on its worst day, and when it did not,
        the client gave up on a command the daemon then finished anyway.

        Called from inside the work, between two steps of it -- never
        from a thread of its own. Two threads writing one TLS
        connection is a trap this code has fallen into before (the
        symptom is an EOF on a connection that is established), so the
        keepalive goes out where nothing else is writing.

        At most one frame per <interval> seconds, so the places that
        call this may call it as often as they like.
        """
        # Nobody is waiting on a socket in API mode, and there is no
        # connection to write to.
        if config.use_api:
            return
        if self.connection is None:
            return
        now = time.time()
        if now - self._last_keepalive < interval:
            return
        self._last_keepalive = now
        response = self.build_response(status_codes.KEEPALIVE, "working")
        self.connection.send(response, timeout=config.connection_timeout)

    def build_response(self, status, message, binary_data=None, compress=None):
        """ Build response. Encrypted once the preauth made the keys:
        from then on the client takes nothing else. """
        if compress is None:
            compress = self.compresss_response

        response = build_response(status, message,
                            binary_data=binary_data,
                            compress=compress,
                            cipher=self.session_cipher)
        if config.use_api:
            self.last_response = response

        return response

    def cleanup(self):
        """ Is called on client disconnect. """
        self.authenticated = False
        self.username = None
        self.token = None
        self.src_token = None
        self.peer_challenge = None
        self.peer = None
        self._peer_searched = False
        self.peer_cert = None
        self.disabled_peer_session = False
        self.redirect_challenge = None

        self.client = None
        self.client_name = None
        self.client_proc = None
        self.client_pid = None
        self.client_user = None
        self.client_cn = None

        self.host_type = None
        self.host_name = None
        self.host_realm = None
        self.host_site = None
        self.host_fqdn = None

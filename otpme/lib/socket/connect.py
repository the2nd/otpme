# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import pwd
import ssl
import signal
import socket
import struct
#import threading

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import re
from otpme.lib import net
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import filetools

from otpme.lib.exceptions import *

# The prefix of the socket of an otpme-agent, which runs as its user.
AGENT_SOCKET_PREFIX = "otpme-agent-"

def allowed_peer_users(socket_path):
    """ Who may be listening on the unix socket <socket_path>.

    The sockets directory is world-writable (sticky): a daemon removes
    its socket when it starts and binds a new one, and until then any
    local user can put one of their own under that name. A client that
    talks to it hands over what it came to say -- root's PAM a
    passphrase, or takes "yes" for an answer from authorize_token. So
    the other end has to be root or the OTPme user, and for the socket
    of an otpme-agent also the user it is named after.
    """
    allowed = ["root", config.user]
    socket_name = os.path.basename(socket_path)
    if socket_name.startswith(AGENT_SOCKET_PREFIX):
        allowed.append(socket_name[len(AGENT_SOCKET_PREFIX):])
    return allowed

def get_peer_user(sock):
    """ The user the other end of the unix socket <sock> runs as, as the
    kernel says (SO_PEERCRED): for a connect() the process that called
    listen(). None for a uid without a name. """
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                            struct.calcsize('3i'))
    _pid, uid, _gid = struct.unpack('3i', creds)
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return None

def check_peer(sock, socket_path):
    """ Raise if <sock> was not answered by whom <socket_path> is for. """
    peer_user = get_peer_user(sock)
    if peer_user in allowed_peer_users(socket_path):
        return peer_user
    msg = _("Refusing unix socket {socket}: it is served by user {user}, not by OTPme.")
    msg = msg.format(socket=socket_path, user=peer_user)
    raise OTPmeException(msg)

class ConnectSocket(object):
    """ Class to handle connections to TCP or unix sockets. """
    def __init__(self, socket_uri, use_ssl=True, ssl_version=ssl.PROTOCOL_TLSv1_2,
        cert=None, key=None, ca_data=None, verify_server=True,
        blocking=True, socket_handler=None, daemon=None):
        # The daemon we connect to, if we know. Only used to decide
        # whether this connection asks for a socket buffer of its own
        # (daemon_socket_buffer): the two sides of a transfer both want
        # the room, so this is the other half of what listen.py does.
        self.daemon = daemon
        # Will hold certificate infos of peer.
        self.peer_cert = None
        # Our socket URI string. e.g. tcp://127.0.0.1:8080
        self.socket_uri = socket_uri
        self.blocking = blocking
        self.address = None
        # SSL stuff.
        self.use_ssl = use_ssl
        self.key_file = None
        self.key_pass = None
        self.cert_file = None
        self.ca_data_file = None
        self.timeout = None
        self._socket = None
        self.connected = False
        self.logger = config.logger

        #is_main_thread = isinstance(threading.current_thread(), threading._MainThread)
        #if is_main_thread:
        #    # Save original signal handler.
        #    self.org_sigint_handler = signal.getsignal(signal.SIGINT)
        #    self.org_sigterm_handler = signal.getsignal(signal.SIGTERM)
        #    # Install the new SIGINT handler.
        #    signal.signal(signal.SIGTERM, self.signal_handler)
        #    signal.signal(signal.SIGINT, self.signal_handler)

        # Handle unix sockets.
        if self.socket_uri.startswith("socket://"):
            # Get protocol.
            self.protocol = re.sub('^([^:]*):.*$', r'\1', self.socket_uri)
            # Get unix socket path.
            self.socket = re.sub('^socket://(.*)', r'\1', self.socket_uri)

            if not os.path.exists(self.socket):
                msg = _("Unix socket does not exist: {socket}")
                msg = msg.format(socket=self.socket)
                raise OTPmeException(msg)

            # Create socket.
            try:
                self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            except socket.error as msg:
                msg = _("Failed to create socket. Error code: {code}, Error message: {message}")
                msg = msg.format(code=msg[0], message=msg[1])
                raise OTPmeException(msg) from None

        # Handle TCP sockets.
        elif self.socket_uri.startswith("tcp://"):
            self.protocol, self.address, self.port = net.parse_socket_uri(self.socket_uri)
            # Set socket tuple.
            self.socket = (self.address, self.port)

            # Resolve target so we know which family to open. For literals
            # getaddrinfo just echoes them back; for hostnames we get both
            # v4 and v6 candidates and pick the first that works later.
            try:
                infos = socket.getaddrinfo(self.address, self.port,
                                            0, socket.SOCK_STREAM)
            except socket.gaierror as e:
                msg = _("Failed to resolve {addr}: {error}")
                msg = msg.format(addr=self.address, error=e)
                raise OTPmeException(msg) from e
            # Prefer v6 over v4 (RFC 6724 ordering).
            infos.sort(key=lambda r: 0 if r[0] == socket.AF_INET6 else 1)
            family, socktype, proto, _canon, sockaddr = infos[0]
            self._gai_candidates = infos
            self.socket = sockaddr[:2]

            try:
                self._socket = socket.socket(family, socktype, proto)
            except socket.error as msg:
                msg = _("Failed to create socket. Error code: {code}, Error message: {message}")
                msg = msg.format(code=msg[0], message=msg[1])
                raise OTPmeException(msg) from None
            # Set send/recv buffer, for the daemons that move data in
            # bulk. Both ends of a transfer want the room, so this is
            # the other half of what listen.py does -- see
            # daemon_socket_buffer in otpme/lib/otpme_config.py for why
            # only some of them ask.
            buffer_size = config.daemon_socket_buffer.get(self.daemon)
            if buffer_size:
                self._socket.setsockopt(socket.SOL_SOCKET,
                                    socket.SO_SNDBUF, buffer_size)
                self._socket.setsockopt(socket.SOL_SOCKET,
                                    socket.SO_RCVBUF, buffer_size)
            # Disable Nagle's algorithm for lower latency.
            if self.protocol == "tcp":
                self._socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                # Before connect(): the window is agreed on in the
                # handshake. See daemon_tcp_window_clamp in
                # otpme/lib/otpme_config.py for why.
                window_clamp = config.daemon_tcp_window_clamp.get(self.daemon)
                if window_clamp:
                    self._socket.setsockopt(socket.IPPROTO_TCP,
                                        socket.TCP_WINDOW_CLAMP,
                                        window_clamp)

            # Create SSL socket if requested.
            if self.use_ssl and cert and key:
                from otpme.lib.pki.cert import SSLCert
                # Encrypt cert private key with password.
                self.key_pass = stuff.gen_secret(len=32)
                self.key_pass = self.key_pass.encode("ascii")
                _cert = SSLCert(key=key)
                key = _cert.encrypt_key(passphrase=self.key_pass)

                # Temp file paths.
                self.cert_file = os.path.join(config.tmp_dir, f"{stuff.gen_secret(32)}-cert.pem")
                self.key_file = os.path.join(config.tmp_dir, f"{stuff.gen_secret(32)}-key.pem")
                self.ca_data_file = os.path.join(config.tmp_dir, f"{stuff.gen_secret(32)}-ca_data.pem")

                # Build dict with all temp files to create.
                tmp_files = {}
                tmp_files[self.cert_file] = cert
                tmp_files[self.key_file] = key
                if verify_server:
                    tmp_files[self.ca_data_file] = ca_data

                # Create all needed temp files.
                for tmp_file in tmp_files:
                    file_content = tmp_files[tmp_file]
                    # Try to create file.
                    if os.path.exists(tmp_file):
                        log_msg = _("Cert file '{file}' exists, removing.", log=True)[1]
                        log_msg = log_msg.format(file=tmp_file)
                        self.logger.warning(log_msg)

                    # Create file.
                    fd = open(tmp_file, "w")

                    # Set permissions.
                    filetools.set_fs_permissions(path=tmp_file,
                                                mode=0o600,
                                                recursive=False)
                    # Write file content.
                    file_content = str(file_content)
                    fd.write(file_content)
                    fd.close()

            if self.use_ssl:
                # Our own context, not ssl.create_default_context(): the
                # only thing that one adds is the CA store of the
                # system, which is read on every connection and never
                # looked at -- OTPme verifies against the CA of its
                # realm, loaded below, or against nothing at all. It is
                # also a wider trust than intended, because the roots
                # of the system stay in the store next to ours and the
                # host name is not checked.
                #
                # PROTOCOL_TLS_CLIENT brings the settings
                # create_default_context() is otherwise there for: no
                # SSLv2, no SSLv3, no compression, server cipher
                # preference, single DH and ECDH use.
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ## Enable PFS.
                #ctx.set_ecdh_curve('secp384r1')
                #ctx.set_ecdh_curve('prime256v1')

                # Verify server certificate and CRL.
                if verify_server:
                    # Hostname verification is intentionally disabled:
                    # OTPme issues separate single-SAN certs per role
                    # (node_fqdn, mgmt_fqdn, sso_fqdn) but the listen
                    # socket in otpme/lib/socket/listen.py loads exactly
                    # one cert without an SNI callback. A client that
                    # connects via mgmt_fqdn would therefore fail the
                    # hostname check against a node_fqdn cert.
                    # Future fix: multi-SAN certs, server-side SNI
                    # dispatch, or certificate pinning against the PKI.
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_REQUIRED
                    ctx.verify_flags = ssl.VERIFY_CRL_CHECK_CHAIN
                    ctx.load_verify_locations(cafile=self.ca_data_file,
                                            capath=None, cadata=None)
                else:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE

                # Load client certificate.
                if self.cert_file and self.key_file:
                    ctx.load_cert_chain(certfile=self.cert_file,
                                        keyfile=self.key_file,
                                        password=self.key_pass)

                # Add SSL socket.
                self._socket = ctx.wrap_socket(self._socket,
                                            server_side=False,
                                            do_handshake_on_connect=True,
                                            suppress_ragged_eofs=True,
                                            server_hostname=None)
                self.remove_cert_files()

        if not self._socket:
            msg = _("Unsupported socket URI: {uri}")
            msg = msg.format(uri=self.socket_uri)
            raise OTPmeException(msg)

        # Init socket handler
        if socket_handler is None:
            self.socket_handler = None
        else:
            self.socket_handler = socket_handler("client", self._socket)

    def __getattr__(self, name):
        """ Map to original methods. """
        return getattr(self._socket, name)

    def signal_handler(self, _signal, frame):
        """ Handle signals """
        if _signal != 15:
            return
        self.remove_cert_files()
        # Return control to original signal handler.
        signal.signal(signal.SIGINT, self.org_sigint_handler)
        signal.signal(signal.SIGTERM, self.org_sigterm_handler)

    def connect(self, timeout=15, connect_timeout=3, quiet=False, **kwargs):
        """ Connect to remote socket and read first packet. """
        if self.connected:
            msg = _("Already connected: {uri}")
            msg = msg.format(uri=self.socket_uri)
            raise AlreadyConnected(msg)
        if timeout is None:
            timeout_msg = "None"
        else:
            timeout_msg = f"{timeout}s"
        if connect_timeout is None:
            connect_timeout_msg = "None"
        else:
            connect_timeout_msg = f"{connect_timeout}s"

        if not quiet:
            if config.debug_level("connections") > 0:
                log_msg = _("Connecting to '{uri}' (tmo={connect_timeout}/{timeout})", log=True)[1]
                log_msg = log_msg.format(uri=self.socket_uri, connect_timeout=connect_timeout_msg, timeout=timeout_msg)
                self.logger.debug(log_msg)

        try:
            # Set connect timeout.
            self.set_timeout(connect_timeout)
            # Try to connect.
            self._socket.connect(self.socket)
            # Set connection timeout.
            self.set_timeout(timeout)
            self.connected = True
        except Exception as e:
            #config.raise_exception()
            msg = _("Error connecting to '{uri}': {error}")
            msg = msg.format(uri=self.socket_uri, error=e)
            raise OTPmeException(msg) from e

        # Before a word is read or sent: whoever listens on a unix socket
        # has to be the one it is for, see allowed_peer_users().
        if self.protocol == "socket":
            try:
                check_peer(self._socket, self.socket)
            except Exception:
                self._close()
                raise

        if self.use_ssl:
            # Set cert info of peer.
            self.peer_cert = self._socket.getpeercert(binary_form=True)

        try:
            data = self.recv(timeout=timeout)
        except Exception as e:
            self._close()
            msg = _("Error receiving data from '{uri}': {error}")
            msg = msg.format(uri=self.socket_uri, error=e)
            config.raise_exception()
            raise OTPmeException(msg) from e

        return data

    def set_blocking(self, blocking=None):
        """ Set blocking mode. """
        if blocking is None:
            blocking = self.blocking
        if blocking:
            self._socket.setblocking(1)
        else:
            self._socket.setblocking(0)

    def set_timeout(self, timeout):
        """ Set socket timeout. """
        # settimeout() requires None for no timeout.
        if timeout == 0:
            timeout = None
        # Set timeout.
        self._socket.settimeout(timeout)
        self.timeout = timeout

    def send(self, data, blocking=None, timeout=None, **kwargs):
        """ Send data. """
        org_timeout = self.timeout
        if timeout is not None:
            self.set_timeout(timeout)
        try:
            # Set socket stuff.
            #self.set_blocking(blocking)
            if self.socket_handler:
                # Send quit command without any encoding.
                if data == "quit":
                    return self.socket_handler.raw_send(data=data)
                else:
                    return self.socket_handler.send(data=data)
            else:
                try:
                    return self._socket.send(data)
                except socket.timeout as e:
                    self._close()
                    raise ConnectionTimeout(_("Connection timed out.")) from e
        except ConnectionQuit as e:
            self._close()
            raise ConnectionQuit(e) from e
        except Exception as e:
            self._close()
            msg = _("Error sending data: {error} ({socket_uri})")
            msg = msg.format(error=e, socket_uri=self.socket_uri)
            raise OTPmeException(msg) from e
        finally:
            # Only while the socket is still open: the paths above close
            # it on a timeout or a lost connection, and setting a
            # timeout on a closed one raises EBADF -- which would then
            # take the place of the exception we are on our way out
            # with, and a hangup would read as "Bad file descriptor".
            if timeout is not None and self.connected:
                self.set_timeout(org_timeout)

    def sendall(self, data, blocking=None, timeout=None, **kwargs):
        """ Send data. """
        org_timeout = self.timeout
        if timeout is not None:
            self.set_timeout(timeout)
        try:
            # Set socket stuff.
            #self.set_blocking(blocking)
            if self.socket_handler:
                return self.socket_handler.sendall(data=data)
            else:
                try:
                    return self._socket.sendall(data)
                except socket.timeout as e:
                    self._close()
                    raise ConnectionTimeout(_("Connection timed out.")) from e
        except ConnectionQuit as e:
            self._close()
            raise ConnectionQuit(e) from e
        except Exception as e:
            self._close()
            msg = _("Error sending all data: {error} ({socket_uri})")
            msg = msg.format(error=e, socket_uri=self.socket_uri)
            raise ConnectionError(msg) from e
        finally:
            # Only while the socket is still open: the paths above close
            # it on a timeout or a lost connection, and setting a
            # timeout on a closed one raises EBADF -- which would then
            # take the place of the exception we are on our way out
            # with, and a hangup would read as "Bad file descriptor".
            if timeout is not None and self.connected:
                self.set_timeout(org_timeout)

    def recv(self, recv_buffer=None, blocking=None, timeout=None, **kwargs):
        """ Receive data. """
        # Read at call time: a default argument would keep the value
        # from import over a config reload.
        if recv_buffer is None:
            recv_buffer = config.max_request_size
        org_timeout = self.timeout
        if timeout is not None:
            self.set_timeout(timeout)
        try:
            # Set socket stuff.
            #self.set_blocking(blocking)
            if self.socket_handler:
                data = self.socket_handler.recv(recv_buffer=recv_buffer)
            else:
                try:
                    data = self._socket.recv(recv_buffer)
                except socket.timeout as e:
                    self._close()
                    raise ConnectionTimeout(_("Connection timed out.")) from e
        except ConnectionTimeout as e:
            self._close()
            raise
        except ConnectionQuit as e:
            self._close()
            raise ConnectionQuit(e) from e
        except Exception as e:
            self._close()
            msg = _("Error receiving data: {error}")
            msg = msg.format(error=e)
            config.raise_exception()
            raise ConnectionError(msg) from e
        finally:
            # Only while the socket is still open: the paths above close
            # it on a timeout or a lost connection, and setting a
            # timeout on a closed one raises EBADF -- which would then
            # take the place of the exception we are on our way out
            # with, and a hangup would read as "Bad file descriptor".
            if timeout is not None and self.connected:
                self.set_timeout(org_timeout)
        return data

    def remove_cert_files(self):
        """ Remove temporary SSL cert/key files. """
        if self.cert_file:
            if os.path.exists(self.cert_file):
                os.remove(self.cert_file)
        if self.key_file:
            if os.path.exists(self.key_file):
                os.remove(self.key_file)
        if self.ca_data_file:
            if os.path.exists(self.ca_data_file):
                os.remove(self.ca_data_file)

    def hand_over(self):
        """ The socket is somebody else's from now on.

        For a connection that has stopped being an OTPme connection and
        been given to something else -- racd hands one to a remote access
        session, and what travels through it from then on is SSH.

        After this nothing here touches the socket again. It has to be
        this way round rather than "remember not to close it": closing a
        connection sends "quit" on it and shuts it down, and the socket no
        longer being ours means those four bytes land in the middle of
        somebody's session and the shutdown takes it down. Whoever closes
        connections does not know which of them are still connections, so
        the ones that are not say so here.
        """
        self.connected = False
        self._socket = None
        self.socket_handler = None
        self.remove_cert_files()

    def close(self):
        """ Close socket. """
        if self._socket is None:
            # Handed over. Not ours to close.
            return
        if not self.connected:
            self._close()
            return
        self.connected = False
        if config.debug_level("connections") > 0:
            log_msg = _("Closing connection to '{uri}'", log=True)[1]
            log_msg = log_msg.format(uri=self.socket_uri)
            self.logger.debug(log_msg)
        self.send("quit", timeout=0.01)
        self._close()

    def _close(self):
        """ Close socket. """
        self.connected = False
        if self._socket is None:
            # Handed over. Not ours to close.
            return
        # Shutdown socket.
        try:
            self._socket.shutdown(socket.SHUT_RDWR)
        except IOError:
            pass
        # Attempt graceful SSL shutdown.
        if hasattr(self._socket, 'unwrap'):
            try:
                self._socket.unwrap()
            except ValueError:
                pass
        # Close socket.
        try:
            self._socket.close()
        except OSError:
            pass
        self.remove_cert_files()

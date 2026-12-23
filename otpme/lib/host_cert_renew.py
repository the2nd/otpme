# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" The certificate of a host, renewed before it runs out.

hostd on the host asks syncd on a node of its site whether its
certificate is due (get_cert_renew). The node decides it, from the
certificate on the host object, from host_cert_renew and from
host_cert_renew_at. Then in two steps:

 1. renew_cert: the host sends a certificate request. The node signs it
    and keeps the new certificate on the host object as pending_cert.
    The old certificate stays good. The host checks what it got and
    writes it to cert-new.pem.

 2. confirm_cert: the host opens a new connection with the new
    certificate as its TLS client certificate, which shows that it has
    the certificate and the key that goes with it. The node takes the
    new certificate as the one of the host, revokes the old one and
    says ok. Only then does the host write it to cert.pem and remove
    cert-new.pem.

With host_cert_key_renew the host makes a new key first and writes it
to key-new.pem, before the request goes out. It goes to key.pem with
the certificate.

The rule for every break in between (power off, suspend, no network):
as long as cert-new.pem is there, a renewal is under way, and hostd
finishes it with confirm_cert. Both steps can be sent again: the node
hands out the same pending certificate for the same key, and a
certificate that is already the one of the host is confirmed again.
What the node says it does not know (neither pending nor current) is
thrown away on the host, and the old certificate stays.

Which pair of files is used is decided by pick_pair(), when the files
are read (host.load_data()): the new certificate where there is a key
that goes with it. So a host that stopped between the revocation on the
node and the end comes up with the good pair. cert-new.pem and
key-new.pem are hostd's alone (0600): a user reads cert.pem and key.pem,
and gets the new pair once they hold it (host.refresh_ssl_data()).

Hosts only. A node certificate is a server certificate as well and
stays with otpme-tool renew_cert.

The functions here need no realm: the tests load this file alone.
Everything that needs one is imported where it is used.
"""
import os
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

# host_cert_renew when nothing is set: six months (6M). A host that is
# away for a while, a loan notebook, still comes back in time.
HOST_CERT_RENEW = 6 * 30 * 86400

# What a node answers when it refuses. The host keeps its files on all
# of them but CERT_UNKNOWN, see HostCertRenew.finish().
CERT_UNKNOWN = "CERT_UNKNOWN"
CERT_RENEW_NOT_DUE = "CERT_RENEW_NOT_DUE"
CERT_REQUEST_INVALID = "CERT_REQUEST_INVALID"
CERT_KEY_RENEW_MISMATCH = "CERT_KEY_RENEW_MISMATCH"
CERT_NO_CERT = "CERT_NO_CERT"
CERT_HOST_DISABLED = "CERT_HOST_DISABLED"
CERT_RENEW_FAILED = "CERT_RENEW_FAILED"

class CertRenewRefused(Exception):
    """ The node does not renew or confirm, and says why in <code>. """
    def __init__(self, code, message=None):
        self.code = code
        if message is None:
            message = code
        super().__init__(message)

def _encode(pem):
    if isinstance(pem, str):
        pem = pem.encode()
    return pem

def load_cert(pem):
    return x509.load_pem_x509_certificate(_encode(pem), default_backend())

def public_key_bytes(pem):
    """ The public key of a certificate, a request or a private key. """
    data = _encode(pem)
    if b"CERTIFICATE REQUEST" in data:
        public_key = x509.load_pem_x509_csr(data, default_backend()).public_key()
    elif b"CERTIFICATE" in data:
        public_key = load_cert(data).public_key()
    else:
        # Workaround for https://github.com/pyca/cryptography/issues/7236
        private_key = serialization.load_pem_private_key(data=data,
                                        password=None,
                                        backend=default_backend(),
                                        unsafe_skip_rsa_key_validation=True)
        public_key = private_key.public_key()
    return public_key.public_bytes(encoding=serialization.Encoding.DER,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo)

def same_public_key(a, b):
    """ Whether two of certificate, request and key have the same public
    key. False for anything that cannot be read. """
    if not a or not b:
        return False
    try:
        return public_key_bytes(a) == public_key_bytes(b)
    except Exception:
        return False

def fingerprint(cert):
    """ SHA256 of the certificate, None for none. """
    if not cert:
        return None
    try:
        return load_cert(cert).fingerprint(hashes.SHA256()).hex()
    except Exception:
        return None

def same_cert(a, b):
    a_fp = fingerprint(a)
    if a_fp is None:
        return False
    return a_fp == fingerprint(b)

def get_cn(pem):
    """ The CN of a certificate or a request. """
    data = _encode(pem)
    if b"CERTIFICATE REQUEST" in data:
        x = x509.load_pem_x509_csr(data, default_backend())
    else:
        x = load_cert(data)
    cn = x.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    if not cn:
        return None
    return cn[0].value

def get_validity(cert):
    """ When the certificate became valid and when it runs out. """
    x = load_cert(cert)
    return x.not_valid_before_utc.timestamp(), x.not_valid_after_utc.timestamp()

def renew_window(lifetime, renew):
    """ How long before the end a certificate is renewed.

    host_cert_renew, but half of the lifetime at most. Else a short
    certificate would be due the moment it was made, and the host would
    renew it on every round.
    """
    return min(renew, lifetime / 2)

def renew_due(cert, renew, now=None, renew_at=None):
    """ Whether the certificate is to be renewed now.

    By host_cert_renew, before its end. Or by host_cert_renew_at, a day
    (as timestamp) every certificate made before it is renewed on: once
    the day has come, and not for one made on it or later. So the new
    certificate is not due again, and a host that joins later is not
    touched. """
    if now is None:
        now = time.time()
    not_before, not_after = get_validity(cert)
    if renew_at is not None:
        if now >= renew_at and not_before < renew_at:
            return True
    window = renew_window(not_after - not_before, renew)
    return now >= (not_after - window)

def is_expired(cert, now=None):
    if now is None:
        now = time.time()
    return now >= get_validity(cert)[1]

def pick_pair(cert, key, new_cert=None, new_key=None):
    """ The certificate and the key to use, out of the files.

    The new certificate where a key goes with it: it is good from the
    moment the node signed it. The one of cert.pem may already be
    revoked, when the host stopped between the confirmation on the node
    and the rename. Else what cert.pem and key.pem hold, as always.
    """
    for x_cert, x_key in ((new_cert, new_key),
                        (new_cert, key),
                        (cert, key),
                        (cert, new_key)):
        if not x_cert or not x_key:
            continue
        if same_public_key(x_cert, x_key):
            return x_cert, x_key
    return cert, key

# The node -------------------------------------------------------------------

def check_request(fqdn, cert_req, current_cert, pending_cert,
    renew, key_renew, now=None, renew_at=None):
    """ What the node does with a request.

    Returns "pending" to hand out the pending certificate again (the
    host asks a second time after it stopped), "sign" to sign the
    request. Raises CertRenewRefused for everything else.
    """
    if now is None:
        now = time.time()
    try:
        cert_req_cn = get_cn(cert_req)
    except Exception as e:
        raise CertRenewRefused(CERT_REQUEST_INVALID) from e
    if cert_req_cn != fqdn:
        raise CertRenewRefused(CERT_REQUEST_INVALID)
    if pending_cert and not is_expired(pending_cert, now):
        if same_public_key(pending_cert, cert_req):
            return "pending"
    if not current_cert:
        raise CertRenewRefused(CERT_NO_CERT)
    if not renew_due(current_cert, renew, now, renew_at=renew_at):
        raise CertRenewRefused(CERT_RENEW_NOT_DUE)
    # host_cert_key_renew decides, not the host: a new key where it is
    # set, the key the host has where it is not.
    same_key = same_public_key(current_cert, cert_req)
    if key_renew == same_key:
        raise CertRenewRefused(CERT_KEY_RENEW_MISMATCH)
    return "sign"

def check_confirm(current_cert, pending_cert, peer_cert):
    """ What the node does with a confirmation.

    "done" where the certificate of the connection is already the one of
    the host (confirmed before, the answer did not arrive), "commit"
    where it is the pending one. CertRenewRefused(CERT_UNKNOWN) else.
    """
    if current_cert and same_cert(current_cert, peer_cert):
        return "done"
    if pending_cert and same_cert(pending_cert, peer_cert):
        return "commit"
    raise CertRenewRefused(CERT_UNKNOWN)

# The host -------------------------------------------------------------------

def get_paths():
    from otpme.lib import config
    ssl_dir = os.path.dirname(config.ssl_cert_file)
    paths = {
            'cert'      : config.ssl_cert_file,
            'key'       : config.ssl_key_file,
            'new_cert'  : os.path.join(ssl_dir, "cert-new.pem"),
            'new_key'   : os.path.join(ssl_dir, "key-new.pem"),
            }
    return paths

def read_file(path):
    """ The content of a file, None where there is none or where we may
    not read it (a user, for the files of hostd). """
    try:
        with open(path, "r") as fd:
            return fd.read() or None
    except (FileNotFoundError, PermissionError):
        return None

def write_in_place(path, content):
    """ Write into the file as it is: owner, group and mode stay. On the
    disk before we go on, the new files are removed after it. """
    with open(path, "w") as fd:
        fd.write(content)
        fd.flush()
        os.fsync(fd.fileno())

class HostCertRenew(object):
    """ The part of hostd: the files on the host and the two steps.

    <send>(command, command_args, cert=None, key=None) sends a sync
    command and returns (status, response). With cert and key it opens a
    connection of its own with that pair. <write>(path, content) writes a
    file whole or not at all. <gen_csr>(key) makes a request for the key,
    or a new key with key=None, and returns (csr, key). <check_cert>(cert)
    says whether the certificate is one of the CA of our site, for our
    name. <reload>() makes the daemons take the new pair.
    """
    def __init__(self, paths, send, write, gen_csr, check_cert,
        reload, logger):
        self.paths = paths
        self.send = send
        self.write = write
        self.gen_csr = gen_csr
        self.check_cert = check_cert
        self.reload = reload
        self.logger = logger

    def read(self, name):
        return read_file(self.paths[name])

    def remove(self, name):
        try:
            os.remove(self.paths[name])
        except FileNotFoundError:
            pass

    def run(self):
        """ Finish a renewal under way, or start one where it is due. """
        new_cert = self.read('new_cert')
        if new_cert:
            return self.finish(new_cert)

        status, response = self.send("get_cert_renew", {})
        if not status:
            log_msg = _("Cannot ask for the host certificate renewal: {error}", log=True)[1]
            log_msg = log_msg.format(error=response)
            self.logger.warning(log_msg)
            return "error"
        if not response.get('renew'):
            # A key of a request that was refused, or of a renewal that
            # is no longer wanted.
            self.remove('new_key')
            return "not_due"

        key = self.read('key')
        new_key = self.read('new_key')
        if response.get('key_renew'):
            # Written before the request goes out: a host that stops
            # after the node signed comes back with the key that fits.
            if new_key:
                cert_req, csr_key = self.gen_csr(new_key)
            else:
                cert_req, csr_key = self.gen_csr(None)
                self.write(self.paths['new_key'], csr_key)
        else:
            self.remove('new_key')
            cert_req, csr_key = self.gen_csr(key)

        log_msg = _("Host certificate is due, sending request...", log=True)[1]
        self.logger.info(log_msg)
        status, new_cert = self.send("renew_cert", {'cert_req': cert_req})
        if not status:
            log_msg = _("Host certificate renewal refused: {error}", log=True)[1]
            log_msg = log_msg.format(error=new_cert)
            self.logger.warning(log_msg)
            return "refused"
        if not same_public_key(new_cert, csr_key):
            log_msg = _("Received host certificate is not for our key.", log=True)[1]
            self.logger.critical(log_msg)
            return "bad_cert"
        if not self.check_cert(new_cert):
            log_msg = _("Received host certificate is not one of the site CA for this host.", log=True)[1]
            self.logger.critical(log_msg)
            return "bad_cert"
        self.write(self.paths['new_cert'], new_cert)
        return self.finish(new_cert)

    def finish(self, new_cert):
        """ Confirm the new certificate, then put it in place. """
        key = self.read('key')
        new_key = self.read('new_key')
        if same_public_key(new_cert, new_key):
            pair_key = new_key
            with_key = True
        elif same_public_key(new_cert, key):
            pair_key = key
            with_key = False
        else:
            # No key to show it with: nobody can use it.
            log_msg = _("No key for the new host certificate, removing it.", log=True)[1]
            self.logger.warning(log_msg)
            self.remove('new_cert')
            return "discarded"

        status, response = self.send("confirm_cert", {},
                                    cert=new_cert,
                                    key=pair_key)
        if status:
            return self.commit(with_key)
        if response == CERT_UNKNOWN:
            return self.discard()

        # A connection with the new certificate that does not come up
        # says nothing. Asked with the certificate of cert.pem, the node
        # tells what it holds. That one by name: an ordinary connection
        # takes the new pair where it fits (pick_pair()), and would be
        # refused the same way.
        status = False
        info = None
        cert = self.read('cert')
        if same_public_key(cert, key):
            status, info = self.send("get_cert_renew", {},
                                    cert=cert,
                                    key=key)
        if status:
            new_fp = fingerprint(new_cert)
            if info.get('cert_fp') == new_fp:
                return self.commit(with_key)
            if info.get('pending_fp') != new_fp:
                return self.discard()
        log_msg = _("Cannot confirm the new host certificate, trying again later: {error}", log=True)[1]
        log_msg = log_msg.format(error=response)
        self.logger.warning(log_msg)
        return "error"

    def commit(self, with_key):
        """ The node holds the new certificate: put it in place.

        Written into cert.pem and key.pem, not renamed over them: those
        belong to the group of the realm users, who read them for their
        own connections, and hostd is no member of it. A file it makes
        would not be readable for them.

        The new files are removed only after that, the key first. A host
        that stops in between has the new files still, pick_pair() takes
        them, and the next run writes them again.
        """
        new_cert = self.read('new_cert')
        if with_key:
            write_in_place(self.paths['key'], self.read('new_key'))
        write_in_place(self.paths['cert'], new_cert)
        if with_key:
            self.remove('new_key')
        self.remove('new_cert')
        log_msg = _("Host certificate renewed.", log=True)[1]
        self.logger.info(log_msg)
        self.reload()
        return "renewed"

    def discard(self):
        log_msg = _("The node does not know the new host certificate, removing it.", log=True)[1]
        self.logger.warning(log_msg)
        self.remove('new_cert')
        self.remove('new_key')
        return "discarded"

def check_issued_cert(cert, fqdn):
    """ Whether <cert> is a certificate of the CA of our site, for <fqdn>. """
    from otpme.lib import config
    from otpme.lib.pki.cert import SSLCert
    cas_unit = config.get_default_unit("ca")
    site_ca_cn = os.path.join("/", config.realm, config.site,
                            cas_unit, config.site_ca)
    try:
        ssl_cert = SSLCert(cert=cert)
        if ssl_cert.get_cn() != fqdn:
            return False
        return ssl_cert.verify_issued_by(config.host_data['ca_data'],
                                        site_ca_cn)
    except Exception:
        return False

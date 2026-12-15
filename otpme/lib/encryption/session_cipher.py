# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" The encryption of an OTPme connection: AES-256-GCM, one key, one IV
and one counter per direction.

Inside TLS on purpose: a gateway that ends TLS in front of the nodes
(planned) must not read or change what a client and a node say to each
other, and a smartcard or SSH challenge is bound to this layer, not to
TLS, so that it holds end to end.

Keys and IVs come from the secret and transcript of the key exchange
(encryption/kex.py), via HKDF-SHA256 with the transcript as salt: one
pair for the requests (client to server), one for the responses
(server to client), and the binding secret challenges are bound to
(session_key).

The nonce of a message is its number in its direction XOR the IV of
that direction, as in TLS 1.3 (RFC 8446 section 5.3). GCM needs a nonce
that never repeats under one key, not a random one: a counter cannot
repeat, and every connection and direction has its own key. The IV
keeps the nonces unpredictable from outside.

The number does not go over the wire: both sides count. A message that
is played twice, taken out or put in another place has the wrong number
and does not decrypt, and the connection ends.
"""
import os
import base64

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from otpme.lib.exceptions import *

KEY_LEN = 32
NONCE_LEN = 12
# With a counter the limit is the nonce space, far beyond this. A
# connection that gets anywhere near it has a bug, not a workload.
MAX_MESSAGES = 2 ** 48

LABEL_CLIENT_KEY = b"otpme session client to server key"
LABEL_CLIENT_IV = b"otpme session client to server iv"
LABEL_SERVER_KEY = b"otpme session server to client key"
LABEL_SERVER_IV = b"otpme session server to client iv"
LABEL_BINDING = b"otpme session binding"

# The one-time key of the preauth exchange: one request, one answer.
PREAUTH_REQUEST_NONCE = (1).to_bytes(NONCE_LEN, "big")
PREAUTH_RESPONSE_NONCE = (2).to_bytes(NONCE_LEN, "big")
PREAUTH_REQUEST_AAD = b"otpme preauth request"
PREAUTH_RESPONSE_AAD = b"otpme preauth response"


class SessionCipherError(OTPmeException):
    """ A message did not decrypt: wrong key, wrong place, changed. """


def has_aes_hardware(cpuinfo="/proc/cpuinfo"):
    """ Whether the CPU does AES in hardware (AES-NI on x86, the AES
    extension on ARM): the "aes" flag in /proc/cpuinfo. None where that
    can not be read. Without it AES-GCM runs in software, some 25 times
    slower: a VM with a generic CPU model (e.g. "Common KVM processor")
    halved what a share read. """
    try:
        with open(cpuinfo, "r") as fd:
            for line in fd:
                key, _sep, value = line.partition(":")
                if key.strip().lower() not in ("flags", "features"):
                    continue
                return "aes" in value.split()
    except OSError:
        return None
    return None


def _derive(secret, transcript, label, length=KEY_LEN):
    hkdf = HKDF(algorithm=hashes.SHA256(),
                length=length,
                salt=transcript,
                info=label)
    return hkdf.derive(secret)


class _Direction(object):
    """ Key, IV and counter of one direction. """
    def __init__(self, secret, transcript, key_label, iv_label):
        self.aead = AESGCM(_derive(secret, transcript, key_label))
        self.iv = int.from_bytes(_derive(secret, transcript, iv_label,
                                        length=NONCE_LEN), "big")
        self.counter = 0

    def next_nonce(self):
        if self.counter >= MAX_MESSAGES:
            msg = _("Too many messages on this connection.")
            raise SessionCipherError(msg)
        nonce = (self.iv ^ self.counter).to_bytes(NONCE_LEN, "big")
        return nonce


class SessionCipher(object):
    """ One side of an encrypted connection. <role> is "client" or
    "server". """
    def __init__(self, secret, transcript, role):
        client = (secret, transcript, LABEL_CLIENT_KEY, LABEL_CLIENT_IV)
        server = (secret, transcript, LABEL_SERVER_KEY, LABEL_SERVER_IV)
        if role == "client":
            send, recv = client, server
        elif role == "server":
            send, recv = server, client
        else:
            msg = _("Unknown role: {role}")
            msg = msg.format(role=role)
            raise OTPmeException(msg)
        self._send = _Direction(*send)
        self._recv = _Direction(*recv)
        # What smartcard, FIDO2 and SSH challenges are bound to
        # (protocols/utils.bind_challenge). The same on both sides.
        self.binding = _derive(secret, transcript, LABEL_BINDING).hex()

    def encrypt(self, data, aad):
        """ Encrypt the next message we send. """
        nonce = self._send.next_nonce()
        self._send.counter += 1
        return self._send.aead.encrypt(nonce, data, aad)

    def decrypt(self, data, aad):
        """ Decrypt the next message we receive. The counter moves on
        only for a message that decrypted. """
        nonce = self._recv.next_nonce()
        try:
            cleartext = self._recv.aead.decrypt(nonce, data, aad)
        except Exception as e:
            msg = _("Message did not decrypt (changed, replayed or out of order).")
            raise SessionCipherError(msg) from e
        self._recv.counter += 1
        return cleartext


def gen_preauth_key():
    """ The one-time key the client sends the server encrypted with the
    site key, for the preauth request and its answer. New for every
    connection, so the two fixed nonces never meet another key. """
    return AESGCM.generate_key(bit_length=256)


def preauth_encrypt(key, data, response=False):
    """ Encrypt the preauth request (or its answer) with the one-time
    key. Returns base64: it travels in a field of a message. """
    nonce, aad = PREAUTH_REQUEST_NONCE, PREAUTH_REQUEST_AAD
    if response:
        nonce, aad = PREAUTH_RESPONSE_NONCE, PREAUTH_RESPONSE_AAD
    if isinstance(data, str):
        data = data.encode()
    blob = AESGCM(key).encrypt(nonce, data, aad)
    return base64.b64encode(blob).decode()


def preauth_decrypt(key, blob, response=False):
    """ Decrypt what preauth_encrypt() made. """
    nonce, aad = PREAUTH_REQUEST_NONCE, PREAUTH_REQUEST_AAD
    if response:
        nonce, aad = PREAUTH_RESPONSE_NONCE, PREAUTH_RESPONSE_AAD
    try:
        data = base64.b64decode(blob, validate=True)
        return AESGCM(key).decrypt(nonce, data, aad)
    except Exception as e:
        msg = _("Preauth data did not decrypt.")
        raise SessionCipherError(msg) from e

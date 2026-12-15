# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" The key exchange of the OTPme protocol (kex = key exchange).

Used for the session key of a connection (preauth) and for the realm
session password (RSP) of a realm login.

The client offers one public key per method it knows, in its order:

    [[<method>, <base64 public key>], ...]

The server takes the first of its own methods that is in the offer and
answers with the name and its part of the exchange. A client that sends
a key for every method it offers never needs a second round.

Both sides end with the same secret and a transcript hash: SHA-256 over
the offer as each side saw it, the method and the answer. Whatever is
derived from the secret is derived with the transcript too. An offer
that was changed on the way (a method taken out to make the server pick
a weaker one) gives each side a different transcript, so different
keys, and the first message that uses them fails.

X25519MLKEM768 is the hybrid of TLS (draft-ietf-tls-ecdhe-mlkem): the
secret is the ML-KEM-768 secret followed by the X25519 secret. It holds
as long as one of the two holds.
"""
import os
import json
import base64
import hashlib

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric import x25519

from otpme.lib.exceptions import *

# The methods we know, best first. The client offers them in this
# order and the server picks in this order. Keep it short: every method
# offered costs the client a key pair per connection.
METHODS = ("X25519MLKEM768",)

# More than this in an offer is not a client of ours.
MAX_OFFER = 8

TRANSCRIPT_LABEL = b"otpme-kex-v1"

MLKEM768_PUBLIC_LEN = 1184
MLKEM768_CIPHERTEXT_LEN = 1088
X25519_LEN = 32


class KexError(OTPmeException):
    """ The key exchange failed: a broken or unusable offer or answer. """


def _b64encode(data):
    return base64.b64encode(data).decode()


def _b64decode(data, length, what):
    if not isinstance(data, str):
        msg = _("Key exchange: {what} is not a string.")
        msg = msg.format(what=what)
        raise KexError(msg)
    try:
        raw = base64.b64decode(data, validate=True)
    except Exception as e:
        msg = _("Key exchange: {what} is not base64.")
        msg = msg.format(what=what)
        raise KexError(msg) from e
    if len(raw) != length:
        msg = _("Key exchange: {what} has a wrong length.")
        msg = msg.format(what=what)
        raise KexError(msg)
    return raw


def transcript(offer, method, reply):
    """ SHA-256 over the offer, the chosen method and the answer. The
    offer is hashed as a whole, in its order, as this side saw it. """
    data = json.dumps([offer, method, reply], separators=(",", ":"))
    return hashlib.sha256(TRANSCRIPT_LABEL + b"\0" + data.encode()).digest()


class _X25519MLKEM768(object):
    """ Hybrid of ML-KEM-768 and X25519. """
    name = "X25519MLKEM768"

    def __init__(self):
        self.mlkem_key = mlkem.MLKEM768PrivateKey.generate()
        self.x25519_key = x25519.X25519PrivateKey.generate()

    def public(self):
        mlkem_pub = self.mlkem_key.public_key().public_bytes_raw()
        x25519_pub = self.x25519_key.public_key().public_bytes_raw()
        return _b64encode(mlkem_pub + x25519_pub)

    @staticmethod
    def respond(public):
        """ Server side: returns (reply, secret). """
        raw = _b64decode(public, MLKEM768_PUBLIC_LEN + X25519_LEN,
                        "public key")
        try:
            mlkem_pub = mlkem.MLKEM768PublicKey.from_public_bytes(
                                    raw[:MLKEM768_PUBLIC_LEN])
            peer_x25519 = x25519.X25519PublicKey.from_public_bytes(
                                    raw[MLKEM768_PUBLIC_LEN:])
            mlkem_secret, ciphertext = mlkem_pub.encapsulate()
            x25519_key = x25519.X25519PrivateKey.generate()
            x25519_secret = x25519_key.exchange(peer_x25519)
        except Exception as e:
            msg = _("Key exchange failed: {error}")
            msg = msg.format(error=e)
            raise KexError(msg) from e
        x25519_pub = x25519_key.public_key().public_bytes_raw()
        reply = _b64encode(ciphertext + x25519_pub)
        return reply, mlkem_secret + x25519_secret

    def finish(self, reply):
        """ Client side: returns the secret. """
        raw = _b64decode(reply, MLKEM768_CIPHERTEXT_LEN + X25519_LEN,
                        "answer")
        try:
            mlkem_secret = self.mlkem_key.decapsulate(
                                    raw[:MLKEM768_CIPHERTEXT_LEN])
            peer_x25519 = x25519.X25519PublicKey.from_public_bytes(
                                    raw[MLKEM768_CIPHERTEXT_LEN:])
            x25519_secret = self.x25519_key.exchange(peer_x25519)
        except Exception as e:
            msg = _("Key exchange failed: {error}")
            msg = msg.format(error=e)
            raise KexError(msg) from e
        return mlkem_secret + x25519_secret


_METHOD_CLASSES = {x.name: x for x in (_X25519MLKEM768,)}


class KexOffer(object):
    """ The client side of one key exchange. """
    def __init__(self, methods=METHODS):
        self._keys = {}
        self.offer = []
        for method in methods:
            key = _METHOD_CLASSES[method]()
            self._keys[method] = key
            self.offer.append([method, key.public()])

    def finish(self, method, reply):
        """ Take the server's answer. Returns (secret, transcript). """
        if not isinstance(method, str) or method not in self._keys:
            msg = _("Key exchange: the server chose a method we did not offer: {method}")
            msg = msg.format(method=method)
            raise KexError(msg)
        secret = self._keys[method].finish(reply)
        return secret, transcript(self.offer, method, reply)


def _check_offer(offer):
    if not isinstance(offer, list) or not offer:
        msg = _("Key exchange: no offer.")
        raise KexError(msg)
    if len(offer) > MAX_OFFER:
        msg = _("Key exchange: too many methods offered.")
        raise KexError(msg)
    offered = {}
    for entry in offer:
        if not isinstance(entry, list) or len(entry) != 2:
            msg = _("Key exchange: broken offer.")
            raise KexError(msg)
        method, public = entry
        if not isinstance(method, str) or not isinstance(public, str):
            msg = _("Key exchange: broken offer.")
            raise KexError(msg)
        if method in offered:
            msg = _("Key exchange: method offered twice: {method}")
            msg = msg.format(method=method)
            raise KexError(msg)
        offered[method] = public
    return offered


def respond(offer, methods=METHODS):
    """ The server side: pick a method and answer.

    Returns (method, reply, secret, transcript). """
    offered = _check_offer(offer)
    for method in methods:
        if method not in offered:
            continue
        reply, secret = _METHOD_CLASSES[method].respond(offered[method])
        return method, reply, secret, transcript(offer, method, reply)
    msg = _("Key exchange: no common method. Offered: {offered}")
    msg = msg.format(offered=", ".join(sorted(offered)))
    raise KexError(msg)

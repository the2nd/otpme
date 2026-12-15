# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" The wire format of a request or response of the OTPme protocol.

    flags     1 byte    FLAG_ENCRYPTED, FLAG_COMPRESSED
    payload             the body, encrypted if FLAG_ENCRYPTED

    body:
    json_len  4 bytes   big endian
    json      json_len  JSON, zlib compressed if FLAG_COMPRESSED
    binary              the rest: binary_data, as it is

Raw bytes, no base64: the socket layer frames every message with its
length (socket/send_recv1.py). Encrypted, the whole body is one
AES-256-GCM message of the connection (encryption/session_cipher.py),
so the JSON part and the binary part are authenticated together, and
the flags byte is authenticated with them.

A connection that has a cipher takes encrypted messages only, and one
that has none takes no encrypted message.
"""
import os
import struct
import ujson

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import config
from otpme.lib.compression.base import compress as _compress
from otpme.lib.compression.base import decompress as _decompress

from otpme.lib.exceptions import *

FLAG_ENCRYPTED = 0x01
FLAG_COMPRESSED = 0x02
KNOWN_FLAGS = FLAG_ENCRYPTED | FLAG_COMPRESSED

AAD_LABEL = b"otpme message v1"
# The frames of the fs protocol (fsd), see wrap().
FS_AAD_LABEL = b"otpme fs frame v1"
COMPRESS_LEVEL = 1


def _aad(flags, label=AAD_LABEL):
    return label + bytes([flags])


def wrap(frame, cipher=None, label=AAD_LABEL):
    """ Put a frame of a protocol with its own format (fs) into a
    message: the flags byte, then the frame, encrypted as one AEAD
    message if there is a cipher. <label> keeps the frames of such a
    protocol apart from the messages of pack(). """
    if cipher is None:
        return b"".join((b"\x00", frame))
    flags = FLAG_ENCRYPTED
    return b"".join((bytes([flags]),
                    cipher.encrypt(frame, _aad(flags, label))))


def unwrap(message, cipher=None, label=AAD_LABEL):
    """ Get the frame out of what wrap() made. The same rules as
    unpack(): a connection with a cipher takes encrypted frames only,
    one without takes none. Returns a memoryview. """
    message = memoryview(message)
    if len(message) < 1:
        msg = _("Invalid message: empty.")
        raise OTPmeException(msg)
    flags = message[0]
    if flags & ~FLAG_ENCRYPTED:
        msg = _("Invalid message: unknown flags.")
        raise OTPmeException(msg)
    if flags & FLAG_ENCRYPTED:
        if cipher is None:
            msg = _("Invalid message: encrypted, but the connection has no key.")
            raise OTPmeException(msg)
        return memoryview(cipher.decrypt(message[1:], _aad(flags, label)))
    if cipher is not None:
        msg = _("Invalid message: not encrypted on an encrypted connection.")
        raise OTPmeException(msg)
    return message[1:]


def pack(data, binary_data=None, cipher=None, compress=True):
    """ Build a message from <data> (JSON-able) and <binary_data>. """
    json_bytes = ujson.dumps(data).encode()
    flags = 0
    if compress:
        json_bytes = _compress(json_bytes, "zlib", COMPRESS_LEVEL)
        flags |= FLAG_COMPRESSED
    if binary_data is None:
        binary_data = b""
    json_len = struct.pack(">I", len(json_bytes))
    # One join each: binary_data may be megabytes, every copy counts.
    if cipher is None:
        return b"".join((bytes([flags]), json_len, json_bytes, binary_data))
    flags |= FLAG_ENCRYPTED
    body = b"".join((json_len, json_bytes, binary_data))
    body = cipher.encrypt(body, _aad(flags))
    return b"".join((bytes([flags]), body))


def unpack(message, cipher=None):
    """ Read a message. Returns (data, binary_data). """
    if not isinstance(message, (bytes, bytearray, memoryview)):
        msg = _("Invalid message: not bytes.")
        raise OTPmeException(msg)
    # Views, not slices: binary_data may be megabytes, every copy counts.
    message = memoryview(message)
    if len(message) < 1:
        msg = _("Invalid message: empty.")
        raise OTPmeException(msg)
    flags = message[0]
    if flags & ~KNOWN_FLAGS:
        msg = _("Invalid message: unknown flags.")
        raise OTPmeException(msg)
    body = message[1:]
    if flags & FLAG_ENCRYPTED:
        if cipher is None:
            msg = _("Invalid message: encrypted, but the connection has no key.")
            raise OTPmeException(msg)
        body = memoryview(cipher.decrypt(body, _aad(flags)))
    elif cipher is not None:
        msg = _("Invalid message: not encrypted on an encrypted connection.")
        raise OTPmeException(msg)
    if len(body) < 4:
        msg = _("Invalid message: too short.")
        raise OTPmeException(msg)
    json_len = struct.unpack(">I", body[:4])[0]
    json_end = 4 + json_len
    if json_end > len(body):
        msg = _("Invalid message: JSON part longer than the message.")
        raise OTPmeException(msg)
    json_bytes = bytes(body[4:json_end])
    binary_data = bytes(body[json_end:])
    if flags & FLAG_COMPRESSED:
        # Capped: the socket frame limits only the compressed size.
        json_bytes = _decompress(json_bytes, "zlib",
                                return_str=False,
                                max_size=config.max_decompressed_size)
    try:
        data = ujson.loads(json_bytes)
    except Exception as e:
        msg = _("Invalid message: broken JSON: {error}")
        msg = msg.format(error=e)
        raise OTPmeException(msg) from e
    return data, binary_data

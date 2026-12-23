# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import hashlib
from passlib.crypto import des
from passlib.crypto.digest import lookup_hash

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

# MD4, for the NT hash. OpenSSL 3 moved it into the legacy provider, so
# hashlib.new("md4") raises on a host that does not load that provider,
# and that used to be worked around by loading it with ctypes behind
# python's back -- in every otpme command there is, see bin/command.py.
#
# passlib brings it, the way it already brings the DES of MS-CHAP above:
# the one of hashlib where the host has it, its own in python where it
# has not. The python one costs 13us against 1us for a password of
# twelve characters, measured, and an authentication asks for two of
# them.
md4 = lookup_hash("md4").const

def generate_nt_response(authenticator_challenge,
    peer_challenge, username, password):
    """ https://tools.ietf.org/html/rfc2759#section-8.1 """
    challenge = challenge_hash(peer_challenge,
                            authenticator_challenge,
                            username)

    nt_hash = nt_password_hash(password)
    return challenge_response(challenge, nt_hash)

def challenge_hash(peer_challenge, authenticator_challenge, username):
    """ https://tools.ietf.org/html/rfc2759#section-8.2 """
    sha1 = hashlib.sha1()
    sha1.update(peer_challenge)
    sha1.update(authenticator_challenge)
    if isinstance(username, str):
        username = username.encode('utf-8')
    sha1.update(username)
    return sha1.digest()[:8]

def nt_password_hash(password):
    """ https://tools.ietf.org/html/rfc2759#section-8.3 """
    if isinstance(password, str):
        pw_bin = password.encode('utf-16')[2:]
    else:
        pw_bin = password[2:]
    password_hash = md4(pw_bin).digest()
    return password_hash

def hash_nt_password_hash(password_hash):
    """ https://tools.ietf.org/html/rfc2759#section-8.4 """
    password_hash_hash = md4(password_hash).digest()
    return password_hash_hash

def challenge_response(challenge, password_hash):
    """ https://tools.ietf.org/html/rfc2759#section-8.5 """
    zpwd = b''.join((password_hash, b'\x00'*5))

    response = b''
    key = des.expand_des_key(zpwd[:7])
    response += des.des_encrypt_block(key, challenge)

    key = des.expand_des_key(zpwd[7:14])
    response += des.des_encrypt_block(key, challenge)

    key = des.expand_des_key(zpwd[14:])
    response += des.des_encrypt_block(key, challenge)

    return response

def generate_authenticator_response(nt_response, peer_challenge,
    authenticator_challenge, username, password=None,
    password_hash=None, password_hash_hash=None):
    """ https://tools.ietf.org/html/rfc2759#section-8.7 """
    magic1 = b"\x4D\x61\x67\x69\x63\x20\x73\x65\x72\x76" \
            b"\x65\x72\x20\x74\x6F\x20\x63\x6C\x69\x65" \
            b"\x6E\x74\x20\x73\x69\x67\x6E\x69\x6E\x67" \
            b"\x20\x63\x6F\x6E\x73\x74\x61\x6E\x74"

    magic2 = b"\x50\x61\x64\x20\x74\x6F\x20\x6D\x61\x6B"  \
            b"\x65\x20\x69\x74\x20\x64\x6F\x20\x6D\x6F" \
            b"\x72\x65\x20\x74\x68\x61\x6E\x20\x6F\x6E" \
            b"\x65\x20\x69\x74\x65\x72\x61\x74\x69\x6F" \
            b"\x6E"

    if password and not password_hash:
        password_hash = nt_password_hash(password)
    if password_hash and not password_hash_hash:
        password_hash_hash = hash_nt_password_hash(password_hash)

    m = hashlib.sha1()
    m.update(password_hash_hash[:16])
    m.update(nt_response[:24])
    m.update(magic1[:39])
    digest = m.digest()

    challenge = challenge_hash(peer_challenge,
                            authenticator_challenge,
                            username)
    n = hashlib.sha1()
    n.update(digest[:20])
    n.update(challenge[:8])
    n.update(magic2[:41])
    authenticator_response = n.hexdigest()
    # auth response must be uppercase. If its not, iOS refuses to authenticate.
    # https://datatracker.ietf.org/doc/html/rfc2759#section-5
    authenticator_response = authenticator_response.upper()

    return f"S={authenticator_response}"

def get_master_key(nt_response, password_hash=None, password_hash_hash=None):
    """ https://tools.ietf.org/html/draft-ietf-pppext-mschapv2-keys-02 """
    magic1 = b"\x54\x68\x69\x73\x20\x69\x73\x20\x74" \
            b"\x68\x65\x20\x4D\x50\x50\x45\x20\x4D" \
            b"\x61\x73\x74\x65\x72\x20\x4B\x65\x79"

    if not password_hash_hash and password_hash:
        password_hash_hash = hash_nt_password_hash(password_hash)

    m = hashlib.sha1()
    m.update(password_hash_hash[:16])
    m.update(nt_response[:24])
    m.update(magic1[:27])
    digest = m.digest()
    master_key = digest[:16]
    return master_key

def get_asymetric_start_key(master_key, session_key_len, is_send, is_server):
    """ https://tools.ietf.org/html/draft-ietf-pppext-mschapv2-keys-02 """
    magic2 = b"\x4F\x6E\x20\x74\x68\x65\x20\x63\x6C\x69" \
            b"\x65\x6E\x74\x20\x73\x69\x64\x65\x2C\x20" \
            b"\x74\x68\x69\x73\x20\x69\x73\x20\x74\x68" \
            b"\x65\x20\x73\x65\x6E\x64\x20\x6B\x65\x79" \
            b"\x3B\x20\x6F\x6E\x20\x74\x68\x65\x20\x73" \
            b"\x65\x72\x76\x65\x72\x20\x73\x69\x64\x65" \
            b"\x2C\x20\x69\x74\x20\x69\x73\x20\x74\x68" \
            b"\x65\x20\x72\x65\x63\x65\x69\x76\x65\x20" \
            b"\x6B\x65\x79\x2E"

    magic3 = b"\x4F\x6E\x20\x74\x68\x65\x20\x63\x6C\x69" \
            b"\x65\x6E\x74\x20\x73\x69\x64\x65\x2C\x20" \
            b"\x74\x68\x69\x73\x20\x69\x73\x20\x74\x68" \
            b"\x65\x20\x72\x65\x63\x65\x69\x76\x65\x20" \
            b"\x6B\x65\x79\x3B\x20\x6F\x6E\x20\x74\x68" \
            b"\x65\x20\x73\x65\x72\x76\x65\x72\x20\x73" \
            b"\x69\x64\x65\x2C\x20\x69\x74\x20\x69\x73" \
            b"\x20\x74\x68\x65\x20\x73\x65\x6E\x64\x20" \
            b"\x6B\x65\x79\x2E"

    shspad1 = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" \
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" \
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" \
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"


    shspad2 = b"\xF2\xF2\xF2\xF2\xF2\xF2\xF2\xF2\xF2\xF2" \
            b"\xF2\xF2\xF2\xF2\xF2\xF2\xF2\xF2\xF2\xF2" \
            b"\xF2\xF2\xF2\xF2\xF2\xF2\xF2\xF2\xF2\xF2" \
            b"\xF2\xF2\xF2\xF2\xF2\xF2\xF2\xF2\xF2\xF2"

    if is_send:
        if is_server:
            s = magic3
        else:
            s = magic2
    else:
        if is_server:
            s = magic2
        else:
            s = magic3

    m = hashlib.sha1()
    m.update(master_key[:16])
    m.update(shspad1[:40])
    m.update(s[:84])
    m.update(shspad2[:40])
    session_key = m.digest()[:session_key_len]
    return session_key

# The MS-CHAP2-Response attribute (RFC 2548 section 2.3.2): Ident (1),
# Flags (1), Peer-Challenge (16), Reserved (8), Response (24).
MSCHAPV2_RESPONSE_LEN = 50

def split_mschapv2_response(response):
    """ The peer challenge and the NT response of an MS-CHAP2-Response
    attribute. """
    if len(response) != MSCHAPV2_RESPONSE_LEN:
        msg = _("MS-CHAP2-Response needs {length} bytes.")
        msg = msg.format(length=MSCHAPV2_RESPONSE_LEN)
        raise ValueError(msg)
    peer_challenge = response[2:18]
    nt_response = response[26:50]
    return peer_challenge, nt_response

def mschapv2_server_reply(nt_response, peer_challenge,
    authenticator_challenge, username, password_hash_hash):
    """ What the server answers when the NT response was right: the
    authenticator response for the client (RFC 2759 section 5) and the
    MPPE keys of the server (RFC 3079 section 3), from the server's side:
    send_key encrypts what the server sends, recv_key what it receives.

    The challenge the NT response was checked with is
    challenge_hash(peer_challenge, authenticator_challenge, username),
    and authd gives password_hash_hash (nt_key) for it. The RADIUS
    module and restd both answer with this, so they answer alike.

    Returns (authenticator_response, send_key, recv_key).
    """
    authenticator_response = generate_authenticator_response(nt_response,
                                                    peer_challenge,
                                                    authenticator_challenge,
                                                    username,
                                                    password_hash_hash=password_hash_hash)
    master_key = get_master_key(nt_response=nt_response,
                                password_hash_hash=password_hash_hash)
    send_key = get_asymetric_start_key(master_key=master_key,
                                    session_key_len=16,
                                    is_send=True,
                                    is_server=True)
    recv_key = get_asymetric_start_key(master_key=master_key,
                                    session_key_len=16,
                                    is_send=False,
                                    is_server=True)
    return authenticator_response, send_key, recv_key

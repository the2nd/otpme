# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" The offline tokens of a login, sealed for the host they are for.

The nodes sent the offline config of the login token (for an OATH token
in mode2 the server secret, for a password token its hash) and the key
for the used OTPs and counters in the clear, to whichever process logged
in: also to a screen unlock that runs as the user, and to otpme-tool
login as the user. Only root stores them (OfflineToken.set_user()), but
they had arrived in the user's process all the same. The node cannot
tell which process asks, so only a key the user cannot read helps: the
host key (hostkey.pem, 0600 for the OTPme user), whose public half the
node has on the host object. Not the key of the TLS certificate, which
the users of the realm may read.

A Fernet key encrypts the data, RSA-OAEP-SHA256 the Fernet key.
"""
import json
import base64

try:
    import os
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import config
from otpme.lib.encryption import fernet

from otpme.lib.exceptions import *

SEAL_VERSION = 1

def seal(data, public_key):
    """ Encrypt <data> (JSON) for the holder of the private half of
    <public_key>, a PEM as the host object keeps it. """
    from otpme.lib import encryption
    fernet_key = fernet.gen_key()
    payload = fernet.encrypt(fernet_key, json.dumps(data))
    key = encryption.load_public_key(public_key)
    wrapped_key = key.encrypt(fernet_key.encode())
    sealed = {
            'version'   : SEAL_VERSION,
            'key'       : base64.b64encode(wrapped_key).decode(),
            'data'      : payload,
            }
    return sealed

def open_sealed(sealed, private_key):
    """ What seal() encrypted, with the private key PEM. """
    from otpme.lib import encryption
    try:
        version = sealed['version']
        wrapped_key = base64.b64decode(sealed['key'])
        payload = sealed['data']
    except Exception as e:
        msg = _("Malformed sealed offline tokens: {error}")
        msg = msg.format(error=e)
        raise OTPmeException(msg) from e
    if version != SEAL_VERSION:
        msg = _("Unknown version of sealed offline tokens: {version}")
        msg = msg.format(version=version)
        raise OTPmeException(msg)
    key = encryption.load_private_key(private_key)
    fernet_key = key.decrypt(wrapped_key)
    data = fernet.decrypt(fernet_key, payload)
    return json.loads(data)

def read_host_private_key():
    """ The private host key. Only root and the OTPme user may read it,
    which is the point: anybody else gets an error. """
    try:
        with open(config.host_key_file, "r") as fd:
            return fd.read()
    except Exception as e:
        msg = _("Unable to read host key: {error}")
        msg = msg.format(error=e)
        raise OTPmeException(msg) from e

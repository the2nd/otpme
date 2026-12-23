# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" Config parameters that are encrypted with the key of the site.

Their setters encrypt with the key of the site, their getters decrypt
with it. A new key (otpme-site renew_cert --key) made them unreadable:
backups stopped, and without a copy of backup_key the old backups
could not be read any more. renew_cert --key now decrypts every one of
them with the old key and encrypts it with the new one, before the key
is changed.

How each one is stored:

 rsa     the value encrypted with the key (RSA OAEP, SHA256), as hex.
 sealed  "<key>:<secret>": a Fernet key encrypted like "rsa", and the
         secret encrypted with that Fernet key (otp_push
         seal_api_secret()). Only the first part changes.

A parameter whose setter encrypts with the site key belongs in
SITE_KEY_PARAMETERS, and the object types it is registered for in
SITE_KEY_OBJECT_TYPES. tests/unit/test_site_key.py looks for setters
that do and are missing here.

The functions here need no realm: the tests load this file alone.
"""

SITE_KEY_PARAMETERS = {
            'backup_key'                : 'rsa',
            'backup_repo_password'      : 'rsa',
            'smtp_relay_password'       : 'rsa',
            'push_token_api_key'        : 'sealed',
            'push_token_api_password'   : 'sealed',
            }

# Where they can be set: backup_* on site, unit, node and share,
# smtp_relay_password on the site, the push API on site, unit and user.
SITE_KEY_OBJECT_TYPES = ('site', 'unit', 'node', 'share', 'user')

# What the setters use.
RSA_ARGS = {'algorithm': "SHA256", 'cipher': 'PKCS1_OAEP'}

def reencrypt_value(kind, value, old_key, new_key):
    """ <value> of the kind <kind>, encrypted for <new_key> instead of
    <old_key>. Raises when the old key does not open it. """
    if kind == "rsa":
        cleartext = old_key.decrypt(ciphertext=bytes.fromhex(value),
                                    **RSA_ARGS)
        return new_key.encrypt(cleartext=cleartext, **RSA_ARGS).hex()
    if kind == "sealed":
        sealed_key, sealed_secret = value.split(":", 1)
        secret_key = old_key.decrypt(ciphertext=bytes.fromhex(sealed_key),
                                    **RSA_ARGS)
        sealed_key = new_key.encrypt(cleartext=secret_key, **RSA_ARGS).hex()
        return f"{sealed_key}:{sealed_secret}"
    msg = f"Unknown kind of encrypted value: {kind}"
    raise ValueError(msg)

def encrypted_params(config_params):
    """ The names of the parameters in <config_params> that are
    encrypted with the site key and have a value. """
    return [x for x in SITE_KEY_PARAMETERS if config_params.get(x)]

def reencrypt_params(config_params, old_key, new_key):
    """ The new values of the parameters in <config_params> that are
    encrypted with the site key. Raises on the first one the old key
    does not open; the exception names the parameter, not the value. """
    new_values = {}
    for name in encrypted_params(config_params):
        kind = SITE_KEY_PARAMETERS[name]
        try:
            new_values[name] = reencrypt_value(kind,
                                            config_params[name],
                                            old_key, new_key)
        except Exception as e:
            # The type only: the message of a failed decrypt carries
            # no secret, but one of a split or a hex() might.
            raise ReencryptError(name, type(e).__name__) from None
    return new_values

class ReencryptError(Exception):
    """ <name> could not be encrypted again. """
    def __init__(self, name, error):
        self.name = name
        self.error = error
        super().__init__(f"{name}: {error}")

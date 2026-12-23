# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from .get_class import get_class
from .get_class import get_module

REGISTER_BEFORE = []
REGISTER_AFTER = []

modules = [
        'otpme.lib.token.hotp.hotp',
        'otpme.lib.token.jwt.jwt',
        'otpme.lib.token.link.link',
        'otpme.lib.token.motp.motp',
        'otpme.lib.token.otp_push.otp_push',
        'otpme.lib.token.password.password',
        'otpme.lib.token.script_otp.script_otp',
        'otpme.lib.token.script_static.script_static',
        'otpme.lib.token.ssh.ssh',
        'otpme.lib.token.tiqr.tiqr',
        'otpme.lib.token.totp.totp',
        'otpme.lib.token.u2f.u2f',
        'otpme.lib.token.fido2.fido2',
        'otpme.lib.token.passkey.passkey',
        'otpme.lib.token.yubikey_piv.yubikey_piv',
        'otpme.lib.token.yubikey_hmac.yubikey_hmac',
        ]

def register():
    """ Register modules. """
    from ..register import _register_modules
    _register_modules(modules)

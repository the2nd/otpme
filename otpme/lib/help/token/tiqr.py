# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from . import register_cmd_help

def register():
    register_cmd_help(command="token", help_dict=cmd_help, mod_name="tiqr")

cmd_help = {
    '_need_command'             : True,
    'pin'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token pin [--generate] {token} [pin]'),
                    'cmd'   :   '--generate :auto_pin=True: <|object|> ["pin"]',
                    '_help' :   {
                                    'cmd'                   : _('Set the PIN asked after the phone answered. Kept as hash only.'),
                                    '--generate'            : _('Generate PIN.'),
                                },
                },
    }

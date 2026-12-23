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
    register_cmd_help(command="token", help_dict=cmd_help, mod_name="otp_push")

cmd_help = {
    '_need_command'             : True,
    # The commands of the REST API (restd, see otpme/lib/rest).
    '_rest_commands'            : ['add', 'password', 'push_script',
                                    'push_target'],
    'add'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token add [-r] {token}'),
                    'cmd'   :   '-r :replace=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Add new token.'),
                                    '-r'                    : _('Replace existing token and keep its UUID.'),
                                },
                },

    'password'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token password [--generate] [--weak-password] {token} [password]'),
                    'cmd'   :   '--generate :auto_password=True: --weak-password :weak_password=True: <|object|> ["password"]',
                    '_help' :   {
                                    'cmd'                   : _('Change token password.'),
                                    '--generate'            : _('Generate password.'),
                                },
                },

    'push_script'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token push_script {token} {push_script} [-- script_options]'),
                    'cmd'   :   '<|object|> <"push_script"> ["script_options"]',
                    '_help' :   {
                                    'cmd'                   : _('Change the script that sends the OTP.'),
                                },
                },

    'push_target'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token push_target {token} {mail|sms} [target] [address]'),
                    'cmd'   :   '<|object|> <"push_type"> ["push_target"] ["push_address"]',
                    '_help' :   {
                                    'cmd'                   : _('Change how the OTP is sent, and where to.'),
                                },
                },

    }

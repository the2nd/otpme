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
    register_cmd_help(command="token", help_dict=cmd_help, mod_name="fido2")

cmd_help = {
    '_need_command'             : True,
    # The commands of the REST API (restd, see otpme/lib/rest). Not add
    # and deploy: the token is made with the device on the client.
    '_rest_commands'            : ['uv'],
    'add'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token add [-r] {token}'),
                    'cmd'   :   '-r :replace=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Add new token.'),
                                    '-r'                    : _('Replace existing token and keep its UUID.'),
                                },
                },

    'deploy' : {
                    '_cmd_usage_help' : _('Usage: otpme-token deploy [-d] [-r] [--uv <uv>] [--no-pin] <token>'),
                    'cmd'   :   '-d :debug=True: --no-pin :setup_pin=False: --uv :uv: -r :replace=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Deploy fido2 token.'),
                                    '-r'                    : _('Replace existing token.'),
                                    '--no-pin'              : _('Dont set PIN for fido2 token.'),
                                    '--uv <uv>'             : _('Set fido2 user verification.'),
                                    '-d'                    : _('Enable token related debug output.'),
                                },
                    },

    'uv' : {
                    '_cmd_usage_help' : _('Usage: otpme-token uv <token> <uv>'),
                    'cmd'   :   '<|object|> <uv>',
                    '_help' :   {
                                    'cmd'                   : _('Set user verification.'),
                                },
                    },
    }

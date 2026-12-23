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
    register_cmd_help(command="token", help_dict=cmd_help, mod_name="jwt")

cmd_help = {
    '_need_command'             : True,
    # The commands of the REST API (restd, see otpme/lib/rest). A
    # program can make a token for another one and renew its JWT.
    '_rest_commands'            : ['add', 'gen_jwt', 'del_jwt'],
    'add'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token add [-r] [--valid <time>] {token}'),
                    'cmd'   :   '-r :replace=True: --valid :"valid": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Add new token and show its JWT.'),
                                    '-r'                    : _('Replace existing token and keep its UUID.'),
                                    '--valid <time>'        : _('How long the JWT is valid, e.g. 90D. Without it the JWT does not expire.'),
                                },
                },

    'gen_jwt'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token gen_jwt [--valid <time>] {token}'),
                    'cmd'   :   '--valid :"valid": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Make a new JWT for the REST API. The JWT before stops working.'),
                                    '--valid <time>'        : _('How long the JWT is valid, e.g. 90D. Without it the JWT does not expire.'),
                                },
                },

    'test'    : {
                    # The JWT is asked for, not given on the command line,
                    # where it would end up in the shell history and in ps.
                    '_cmd_usage_help' : _('Usage: otpme-token test {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Check a JWT of the token the way the REST API does (asks for it).'),
                                },
                },

    'del_jwt'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token del_jwt {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Stop the JWT of the token.'),
                                },
                },
    }

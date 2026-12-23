# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time
import string
import datetime
from typing import List
from typing import Union

try:
    import ujson as json
except Exception:
    import json

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import re
from otpme.lib import oid
from otpme.lib import cli
from otpme.lib import sotp
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import otpme_pass
from otpme.lib.idle import notify
from otpme.lib.humanize import units
from otpme.lib.audit import audit_log
from otpme.lib.changelog import object_changelog
from otpme.lib import locking
from otpme.lib.locking import object_lock
from otpme.lib.otpme_acl import check_acls
from otpme.lib.otpme_acl import denied_msg
from otpme.lib.classes.role import get_roles
from otpme.lib.classes.realm import ADMIN_USER
from otpme.lib.job.callback import JobCallback
from otpme.lib.typing import match_class_typing
from otpme.lib.register import register_module
from otpme.lib.classes.otpme_object import load_object
from otpme.lib.classes.otpme_object import uuid_orphans
from otpme.lib.classes.otpme_object import OTPmeObject
from otpme.lib.protocols.utils import register_commands
from otpme.lib.classes.data_objects.used_otp import UsedOTP
from otpme.lib.classes.otpme_object import run_pre_post_add_policies
from otpme.lib.classes.otpme_object import name_len_setter
from otpme.lib.classes.data_objects.token_counter import TokenCounter

from otpme.lib.classes.otpme_object import \
    get_acls as _get_acls
from otpme.lib.classes.otpme_object import \
    get_value_acls as _get_value_acls
from otpme.lib.classes.otpme_object import \
    get_default_acls as _get_default_acls
from otpme.lib.classes.otpme_object import \
    get_recursive_default_acls as _get_recursive_default_acls

from otpme.lib.exceptions import *

logger = config.logger

default_callback = config.get_callback()

# Looking for a used OTP and writing it, offline, see _add_used_otp().
USED_OTP_LOCK_TYPE = "used_otp"
locking.register_lock_type(USED_OTP_LOCK_TYPE, module=__file__)

write_acls =  [
            "set_temp_password",
            "force_password",
            # upgrade_pass_hash() asks for it and it was in no list, so
            # only an admin could upgrade the hash of a token.
            "upgrade_pass_hash",
            # test() verifies a password or OTP without counting a
            # failure. The token itself and the default token of its user
            # get it from the token_acls policy, others only when given.
            "test",
        ]

read_acls = []

read_value_acls = {
                "view"  : [
                        "token_type",
                        "device_name",
                        "accessgroups",
                        "groups",
                        "hosts",
                        "nodes",
                        "roles",
                        "scopes",
                        "pass_type",
                        "pin",
                        "pin_status",
                        # The hashes of the password and of a temporary
                        # one, asked as view_all:password.
                        "password",
                        "temp_password_expire",
                        "used_otp_salt",
                        "auth_script",
                        "dynamic_groups",
                        "token_data",
                        "portal_mgmt",
                        ],
                # The other direction: not what this token holds, but
                # who holds this token.
                "find"  : [
                        "roles",
                        "groups",
                        "accessgroups",
                        "scopes",
                        "shares",
                        "hosts",
                        "nodes",
                        "clients",
                        "vlans",
                        ],
            }

write_value_acls = {
                    "add"  : [
                                "dynamic_group",
                            ],
                    "remove"  : [
                                "dynamic_group",
                            ],
                    "set"   : [
                                "config",
                            ],
                    "edit"  : [
                                "pin",
                                "password",
                                "device_name",
                                "token_data",
                            ],
                    "enable"  : [
                                "portal_mgmt",
                            ],
                    "disable"  : [
                                "portal_mgmt",
                            ],
                }

default_acls = []

recursive_default_acls = []

commands = {
    # No 'add' here. A token is added through the user it belongs to
    # (User.add_token()), which is what the CLI rewrites "otpme-token
    # add" to, see CommandHandler.handle_token_add_del_command(). The
    # entry that used to sit here came from the dictionary object and
    # declared dict_name/dict_type as the arguments of Token.add(),
    # which takes an owner_uuid -- so anything reaching it through the
    # API got a TypeError instead of a token.
    'get_config'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_config_parameter',
                    'args'              : ['parameter'],
                    'dargs'             : {'verify_acls':True},
                    'job_type'          : 'process',
                    },
                },
            },
    'changelog'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_changelog',
                    'job_type'          : 'process',
                    },
                },
            },
    'show_oid'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_oid',
                    'oargs'             : ['full'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'show_uuid'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_uuid',
                    'job_type'          : 'thread',
                    },
                },
            },
    'edit_changelog'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'edit_changelog',
                    'args'              : ['entry_id', 'comment'],
                    'job_type'          : 'process',
                    },
                },
            },
    'del_changelog'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'del_changelog',
                    'args'              : ['entry_id'],
                    'job_type'          : 'process',
                    },
                },
            },
    'clear_changelog'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'clear_changelog',
                    'job_type'          : 'process',
                    },
                },
            },
    'touch'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'touch',
                    'job_type'          : 'process',
                    },
                },
            },
    'dump_token_data'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'dump_token_data',
                    'job_type'          : 'thread',
                    },
                },
            },
    'set_token_data'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'set_token_data',
                    'args'              : ['token_data'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'test'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'test',
                    'job_type'          : 'process',
                    },
                },
            },
    'show'   : {
            'default'    : {
                'missing'    : {
                    'method'            : cli.show_getter("token"),
                    'oargs'              : [
                                        'max_len',
                                        'show_all',
                                        'output_fields',
                                        'search_regex',
                                        'max_policies',
                                        'max_scopes',
                                        'max_roles',
                                        'limit',
                                        'sort_by',
                                        'reverse',
                                        'header',
                                        'csv',
                                        'csv_sep',
                                        'realm',
                                        'site',
                                        ],
                    'job_type'          : 'thread',
                    },
                'exists'    : {
                    'method'            : 'show',
                    'args'              : ['realm'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'list'   : {
            'default'    : {
                'missing'    : {
                    'method'            : cli.list_getter("token"),
                    'oargs'              : [
                                        'reverse',
                                        'show_all',
                                        'attribute',
                                        'search_regex',
                                        'sort_by',
                                        ],
                    'job_type'          : None,
                    },
                'exists'    : {
                    'method'            : cli.list_getter("token"),
                    'oargs'              : [
                                        'reverse',
                                        'show_all',
                                        'attribute',
                                        'search_regex',
                                        'sort_by',
                                        ],
                    'job_type'          : None,
                    },
                },
            },
    'del'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'delete',
                    'oargs'             : ['add_to_trash'],
                    'job_type'          : 'process',
                    },
                },
            },
    'show_config'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_config_parameters',
                    'oargs'              : ['parameter'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'enable'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable',
                    'oargs'             : ['share_notifications', 'persist_mount'],
                    'job_type'          : 'process',
                    },
                },
            },
    'disable'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable',
                    'oargs'             : ['share_notifications', 'persist_mount'],
                    'job_type'          : 'process',
                    },
                },
            },
    'auto_disable'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_auto_disable',
                    'args'              : ['auto_disable'],
                    'oargs'             : ['unused'],
                    'job_type'          : 'process',
                    },
                },
            },
    'auto_delete'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_auto_delete',
                    'args'              : ['auto_delete'],
                    'oargs'             : ['unused'],
                    'job_type'          : 'process',
                    },
                },
            },
    'rename'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'rename',
                    'args'              : ['new_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'move'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'move',
                    'args'              : ['new_token_path'],
                    'oargs'             : ['replace', 'keep_acls'],
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_acl_inheritance'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_acl_inheritance',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable_acl_inheritance'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_acl_inheritance',
                    'job_type'          : 'process',
                    },
                },
            },
    'dump'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'dump',
                    'job_type'          : 'process',
                    },
                },
            },
    'login_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_login_script',
                    'args'              : ['login_script'],
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_login_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_login_script',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable_login_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_login_script',
                    'job_type'          : 'process',
                    },
                },
            },
    'auth_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_auth_script',
                    'args'              : ['auth_script'],
                    'oargs'             : ['script_options'],
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_auth_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_auth_script',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable_auth_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_auth_script',
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_offline'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_offline',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable_offline'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_offline',
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_portal_mgmt'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_portal_mgmt',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable_portal_mgmt'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_portal_mgmt',
                    'job_type'          : 'process',
                    },
                },
            },
    'offline_expiry'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_offline_expiry',
                    'args'              : ['expiry'],
                    'job_type'          : 'process',
                    },
                },
            },
    'offline_unused_expiry'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_offline_unused_expiry',
                    'args'              : ['expiry'],
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_session_keep'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_session_keep',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable_session_keep'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_session_keep',
                    'job_type'          : 'process',
                    },
                },
            },
    'add_acl'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_acl',
                    'cache_update_interval' : 30,
                    'args'              : ['owner_type', 'owner_name', 'acls', 'recursive_acls', 'apply_default_acls',],
                    'dargs'             : {'recursive_acls':False, 'apply_default_acls':False},
                    'job_type'          : 'process',
                    },
                },
            },
    'del_acl'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'del_acl',
                    'cache_update_interval' : 30,
                    'args'              : ['acls'],
                    'oargs'             : ['recursive_acls', 'apply_default_acls'],
                    'dargs'             : {'recursive_acls':False, 'apply_default_acls':False},
                    'job_type'          : 'process',
                    },
                },
            },
    'add_policy'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_policy',
                    'args'              : ['policy_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_policy'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_policy',
                    'args'              : ['policy_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'list_policies'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_policies',
                    'job_type'          : 'thread',
                    'oargs'             : ['return_type', 'policy_types'],
                    'dargs'             : {'return_type':'name', 'ignore_hooks':True},
                    },
                },
            },
    'find_hosts'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_hosts',
                    'job_type'          : 'thread',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'return_type':'name', 'skip_disabled':False},
                    },
                },
            },
    'find_groups'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_groups',
                    'job_type'          : 'thread',
                    'oargs'             : ['return_type', 'include_roles'],
                    'dargs'             : {'return_type':'name', 'include_roles':False},
                    },
                },
            },
    'find_accessgroups'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_accessgroups',
                    'job_type'          : 'thread',
                    'oargs'             : ['return_type', 'include_roles'],
                    'dargs'             : {'return_type':'name', 'include_roles':False},
                    },
                },
            },
    'find_nodes'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_nodes',
                    'job_type'          : 'thread',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'return_type':'name', 'skip_disabled':False},
                    },
                },
            },
    'find_roles'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_roles',
                    'job_type'          : 'thread',
                    'oargs'             : ['return_type', 'recursive'],
                    'dargs'             : {'return_type':'name', 'skip_disabled':False},
                    },
                },
            },
    'find_scopes'   : {
            'default'    : {
                'exists'    : {
                    # get_scopes() walks past the ACL check that sits on
                    # find_scopes().
                    'method'            : 'find_scopes',
                    'job_type'          : 'thread',
                    'oargs'             : ['return_type', 'include_roles'],
                    'dargs'             : {'return_type':'name', 'skip_disabled':False,
                                        'include_roles':False},
                    },
                },
            },
    'find_shares'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_shares',
                    'job_type'          : 'thread',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'return_type':'name', 'skip_disabled':False},
                    },
                },
            },
    'find_clients'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_objects',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'object_type':'client', 'return_type':'name'},
                    'job_type'          : 'thread',
                    },
                },
            },
    'find_vlans'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_objects',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'object_type':'vlan', 'return_type':'name'},
                    'job_type'          : 'thread',
                    },
                },
            },
    'description'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_description',
                    'oargs'             : ['description'],
                    'job_type'          : 'process',
                    },
                },
            },
    'device_name'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_device_name',
                    'oargs'             : ['device_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'info'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_info',
                    'oargs'             : ['info', 'purpose', 'language'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'dump_info'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'dump_info',
                    'oargs'             : ['purpose', 'language'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'show_info'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_info',
                    'job_type'          : 'thread',
                    },
                },
            },
    'export'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'export_config',
                    'oargs'             : ['password'],
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_orphans'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_orphans',
                    'oargs'             : ['recursive'],
                    'job_type'          : 'process',
                    },
                },
            },
    '_show_config'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_config',
                    'job_type'          : 'thread',
                    },
                },
            },
    'list_acls'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_acls',
                    'job_type'          : 'thread',
                    },
                },
            },
    '_list_card_types'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_card_types',
                    'job_type'          : 'thread',
                    },
                },
            },
    '_list_modes'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_modes',
                    'job_type'          : 'thread',
                    },
                },
            },
    'config'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'set_config_param',
                    'args'              : ['parameter'],
                    'oargs'             : ['value', 'append', 'delete'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'find_acls'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_acls',
                    'job_type'          : 'process',
                    },
                },
            },
    'temp_password'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'set_temp_password',
                    'oargs'             : ['auto_password', 'temp_password', 'duration', 'remove', 'weak_password'],
                    'job_type'          : 'process',
                    },
                },
            },
    'add_dynamic_group'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_dynamic_group',
                    'args'              : ['group_name'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'remove_dynamic_group'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_dynamic_group',
                    'args'              : ['group_name'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'list_dynamic_groups'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_dynamic_groups',
                    'oargs'             : ['include_roles'],
                    # get_dynamic_groups() takes the roles along by
                    # default because that is what a login needs. On the
                    # command line you want to see what is set on this
                    # token, so --include-roles has to be asked for.
                    'dargs'             : {'include_roles':False},
                    'job_type'          : 'thread',
                    },
                },
            },
    }

def get_acls(**kwargs):
    return _get_acls(read_acls, write_acls, **kwargs)

def get_value_acls(split=False, **kwargs):
    result = _get_value_acls(read_value_acls, write_value_acls, split=split, **kwargs)
    config_params = config.get_config_parameters("token")
    if split:
        read_acls = result[0]['view']
        set_acls = result[1]['set']
    else:
        read_acls = result['view']
        set_acls = result['set']
    for x in config_params:
        acl = f"config:{x}"
        read_acls.append(acl)
        set_acls.append(acl)
    return result

def get_default_acls(**kwargs):
    acls = _get_default_acls(default_acls, **kwargs)
    acls += config.get_default_acls("token")
    return acls

def get_recursive_default_acls(**kwargs):
    acls = _get_recursive_default_acls(recursive_default_acls, **kwargs)
    acls += config.get_recursive_default_acls("token")
    return acls

REGISTER_BEFORE = []
REGISTER_AFTER = [
                "otpme.lib.classes.accessgroup",
                "otpme.lib.classes.user",
                "otpme.lib.classes.policy",
                #"otpme.lib.classes.role",
                #"otpme.lib.token",
                "otpme.lib.classes.data_objects.used_otp",
                "otpme.lib.classes.data_objects.failed_pass",
                "otpme.lib.classes.data_objects.token_counter",
                ]

def register():
    register_oid()
    config.register_config_parameter(name="max_token_name_len",
                                    ctype=int,
                                    default_value=128,
                                    setter=name_len_setter,
                                    object_types=['site', 'unit'])
    register_hooks()
    register_backend()
    register_sync_settings()
    register_config_parameters()
    register_commands("token", commands)
    register_module("otpme.lib.classes.role")
    register_module("otpme.lib.classes.data_objects.used_otp")
    config.register_config_var("temp_pass_auth", bool, False)
    config.register_recursive_default_acl("site", "+token")
    config.register_default_acl("unit", "+token")
    config.register_recursive_default_acl("unit", "+token")
    config.register_default_acl("user", "+token")

def register_hooks():
    config.register_auth_on_action_hook("token", "move")
    config.register_auth_on_action_hook("token", "dump_token_data")
    config.register_auth_on_action_hook("token", "set_token_data")
    config.register_auth_on_action_hook("token", "get_otp")
    config.register_auth_on_action_hook("token", "show_pin")
    config.register_auth_on_action_hook("token", "change_pin")
    config.register_auth_on_action_hook("token", "enable_pin")
    config.register_auth_on_action_hook("token", "disable_pin")
    config.register_auth_on_action_hook("token", "enable_mschap")
    config.register_auth_on_action_hook("token", "disable_mschap")
    config.register_auth_on_action_hook("token", "enable_offline")
    config.register_auth_on_action_hook("token", "disable_offline")
    config.register_auth_on_action_hook("token", "change_offline_expiry")
    config.register_auth_on_action_hook("token", "change_offline_unused_expiry")
    config.register_auth_on_action_hook("token", "enable_session_keep")
    config.register_auth_on_action_hook("token", "disable_session_keep")
    config.register_auth_on_action_hook("token", "enable_auth_script")
    config.register_auth_on_action_hook("token", "disable_auth_script")
    config.register_auth_on_action_hook("token", "change_auth_script")
    config.register_auth_on_action_hook("token", "change_password")
    config.register_auth_on_action_hook("token", "add_dynamic_group")
    config.register_auth_on_action_hook("token", "remove_dynamic_group")
    config.register_auth_on_action_hook("token", "set_temp_password")
    config.register_auth_on_action_hook("token", "enable_sso_deploy")
    config.register_auth_on_action_hook("token", "disable_sso_deploy")
    config.register_auth_on_action_hook("token", "enable_portal_mgmt")
    config.register_auth_on_action_hook("token", "disable_portal_mgmt")
    config.register_auth_on_action_hook("token", "change_validity_time")
    config.register_auth_on_action_hook("token", "change_timedrift_tolerance")
    config.register_auth_on_action_hook("token", "change_key_type")
    config.register_auth_on_action_hook("token", "change_ssh_public_key")
    config.register_auth_on_action_hook("token", "change_sign_public_key")
    config.register_auth_on_action_hook("token", "change_encrypt_public_key")
    config.register_auth_on_action_hook("token", "set_config_parameter")

def register_oid():
    full_oid_schema = [ 'realm', 'site', 'user', 'name' ]
    read_oid_schema = [ 'realm', 'user', 'name' ]
    # OID regex stuff.
    user_path_re = oid.object_regex['user']['path']
    realm_name_re = oid.object_regex['realm']['name']
    site_name_re = oid.object_regex['site']['name']
    # The OID form, not the name form: a token of the TOKENSTORE user
    # has to form a valid OID, and that name never passes the regex a
    # user name is checked against.
    user_name_re = oid.object_regex['user']['oid_name']
    token_name_re = r'([0-9a-z]([0-9a-z_.\-:]*[0-9a-z]){0,})'
    token_path_re = f'{user_path_re}[/]{token_name_re}'
    # An OID is not a path, see accessgroup.py. Our OID names the user
    # instead of a unit path, and the read form leaves out the site:
    # "token|<realm>/<user>/<name>" or
    # "token|<realm>/<site>/<user>/<name>".
    #token_oid_re = f'token|{token_path_re}'
    token_oid_re = (f'token[|]{realm_name_re}[/]({site_name_re}[/])?'
                    f'{user_name_re}[/]{token_name_re}')
    oid.register_oid_schema(object_type="token",
                            valid_owners=['user'],
                            full_schema=full_oid_schema,
                            read_schema=read_oid_schema,
                            name_regex=token_name_re,
                            path_regex=token_path_re,
                            oid_regex=token_oid_re)
    rel_path_getter = lambda x: x[-2:]
    oid.register_rel_path_getter(object_type="token",
                                getter=rel_path_getter)
    # OID resovler.
    def token_oid_resolver(object_id):
        token_realm = oid.get_object_realm(object_id)
        token_user = object_id.split("|")[1].split("/")[1]
        token_name = object_id.split("|")[1].split("/")[-1]
        user_oid = f"user|{token_realm}/{token_user}"
        user_oid = oid.get(user_oid, resolve=True)
        token_oid = oid.get(object_type="token",
                            realm=token_realm,
                            site=user_oid.site,
                            user=token_user,
                            name=token_name)
        return token_oid.full_oid
    oid.register_oid_resolver(object_type="token",
                        resolver=token_oid_resolver)
    def get_object_site(object_id):
        """ Get object site from ID. """
        object_site = None
        oid_parts = object_id.split("|")[1].split("/")
        if len(oid_parts) > 3:
            object_site = oid_parts[1]
        return object_site
    oid.register_site_getter(object_type="token",
                        getter=get_object_site)
    def name_checker(object_type, object_name):
        """ Make sure object name is in correct format. """
        regex_string = oid.object_regex[object_type]['name']
        if "/" in object_name:
            regex_string = f"{oid.object_regex['token']['name']}/{regex_string}"
        regex = re.compile(f"^{regex_string}$")
        if regex.match(object_name):
            return True
    oid.register_name_checker(object_type="token",
                                getter=name_checker)
    def unit_getter(object_id):
        """ Get object unit from ID. """
        return None
    oid.register_unit_getter(object_type="token",
                            getter=unit_getter)

def register_config_parameters():
    """ Registger config parameters. """
    # Object types our config parameters are valid for.
    object_types = [
                        'site',
                        'unit',
                        'user',
                    ]
    # Allow to rename default token?
    config.register_config_parameter(name="allow_default_token_rename",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=object_types)
    # Allow deletion of default token?
    config.register_config_parameter(name="allow_default_token_deletion",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=object_types)
    # Allow temp passwords?
    object_types = [
                        'site',
                        'unit',
                        'user',
                        'token',
                    ]
    config.register_config_parameter(name="allow_temp_passwords",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=object_types)
    # Role that is allowed to set temp password if enabled in SSO portal.
    def admin_access_role_setter(role, callback=JobCallback, **kwargs):
        if "/" in role:
            role_site = role.split("/")[0]
            role_name = role.split("/")[1]
        else:
            role_site = config.site
            role_name = role
        result = backend.search(object_type='role',
                                attribute="name",
                                value=role_name,
                                realm=config.realm,
                                site=role_site,
                                return_type="uuid")
        if not result:
            msg = _("Unknown role: {role}")
            msg = msg.format(role=role)
            raise ValueError(msg)
        role_uuid = result[0]
        return role_uuid
    def admin_access_role_getter(role_uuid, callback=JobCallback, **kwargs):
        result = backend.search(object_type='role',
                                attribute="uuid",
                                value=role_uuid,
                                return_type="instance")
        if not result:
            msg = _("Unknown role: {uuid}")
            msg = msg.format(uuid=role_uuid)
            raise ValueError(msg)
        role = result[0]
        role_path = f"{role.site}/{role.name}"
        return role_path
    # The role named here gets the set_temp_password ACL on users that
    # enable admin access, so it must not be selectable by whoever holds
    # write access to a user or token object.
    config.register_config_parameter(name="admin_access_role",
                                    ctype=str,
                                    setter=admin_access_role_setter,
                                    getter=admin_access_role_getter,
                                    orphans=uuid_orphans,
                                    admin_only=True,
                                    allow_empty=True,
                                    object_types=object_types)

def register_backend():
    """ Register object for the file backend. """
    from otpme.lib import token
    # Extension for token dirs.
    token_dir_extension = "token"
    # Generic path getter.
    def _path_getter(token_oid, token_uuid, path_id):
        # Get user OID.
        user_oid = oid.get(object_type="user",
                            realm=token_oid.realm,
                            site=token_oid.site,
                            name=token_oid.user)
        user_uuid = backend.get_uuid(user_oid)
        # Get user "used" dir.
        user_used_dir = backend.get_object_dir(user_oid, user_uuid, "used_dir")
        user_used_dir = user_used_dir['used_dir']['path']
        # Build path to save used token OTPs/counters.
        used_otp_dir = f"{user_used_dir}/{path_id}/{token_uuid}"
        return used_otp_dir
    # Register used token OTP dir.
    otp_path_id = "used_otp"
    def opath_getter(token_oid, token_uuid):
        return _path_getter(token_oid, token_uuid, path_id=otp_path_id)
    backend.register_object_dir(object_type="token",
                                name=otp_path_id,
                                getter=opath_getter,
                                drop=True)
    # Register token counter dir.
    counter_path_id = "token_counter"
    def cpath_getter(token_oid, token_uuid):
        return _path_getter(token_oid, token_uuid, path_id=counter_path_id)
    backend.register_object_dir(object_type="token",
                                name=counter_path_id,
                                getter=cpath_getter,
                                drop=True)
    # Path getter for token paths.
    def path_getter(token_oid, token_uuid):
        """ Get data paths of token. """
        # Get token owner OID.
        user_oid = oid.get(object_type="user",
                            realm=token_oid.realm,
                            site=token_oid.site,
                            name=token_oid.user,
                            resolve=True,
                            full=True)
        # Get token owner config file path.
        user_paths = backend.get_config_paths(user_oid)
        if not user_paths:
            user_paths = backend.get_config_paths(user_oid, use_index=False)
        user_config_file = user_paths['config_file']

        config_paths = {}
        if not user_config_file:
            return config_paths

        # Build token config dir path.
        user_config_dir = os.path.dirname(user_config_file)
        config_dir_name = f"{token_oid.name}.{token_dir_extension}"
        config_dir = os.path.join(user_config_dir, config_dir_name)
        config_paths['config_dir'] = config_dir
        config_paths['rmtree_on_delete'] = [config_dir]

        # Add token dirs (e.g. registered above or by other token class).
        token_dirs = backend.get_object_dir(token_oid, token_uuid)
        for x in token_dirs:
            x_path = token_dirs[x]['path']
            if not x_path:
                continue
            config_paths[x] = x_path
            x_drop = token_dirs[x]['drop']
            if not x_drop:
                continue
            config_paths['rmtree_on_delete'].append(x_path)

        return config_paths
    def index_rebuild(objects):
        after = [
                'realm',
                'site',
                'unit',
                'group',
                'ca',
                'node',
                'host',
                'user',
                ]
        return backend.rebuild_object_index("token", objects, after)
    # Register object to config.
    config.register_object_type(object_type="token",
                            version=2,
                            tree_object=True,
                            uniq_name=False,
                            add_after=["user"],
                            sync_after=["user"],
                            object_cache=10240,
                            cache_region="tree_object",
                            backup_attributes=['realm', 'user', 'name'])
    # Register index attributes.
    token_types = ["token"]
    # What kind of token this is. A host needs it to authenticate
    # offline, without asking anybody.
    config.register_index_attribute('token_type', sync=True,
                                    object_types=token_types)
    # A login happens on the home site of the user, which hands back
    # what an offline login needs; what follows on another site is a
    # JWT auth. So no node of another site looks these up, and the
    # auth handler reads them off the object anyway. user.py sets
    # auth_script_enabled as well.
    config.register_index_attribute('allow_offline', sync=[],
                                    object_types=token_types)
    config.register_index_attribute('auth_script_enabled', sync=[],
                                    object_types=token_types)
    config.register_index_attribute('keep_session', sync=[],
                                    object_types=token_types)
    # The authorization script of a token. Read off the object by
    # whoever runs it; a user has one too, see user.py.
    config.register_index_attribute('auth_script', sync=["node:untrusted"],
                                    object_types=token_types)
    # Who a token belongs to, which a host has to know when it checks
    # one without asking anybody.
    config.register_index_attribute('owner_uuid', sync=True,
                                    object_types=token_types)
    # Which kind of password this token answers with, read where it is
    # checked -- on a host too, when it checks offline.
    config.register_index_attribute('pass_type', sync=True,
                                    object_types=token_types)
    # Asked by the RADIUS server, which runs on a node.
    config.register_index_attribute('support_dot1x', sync=["node:untrusted"],
                                    object_types=token_types)
    # Whether another token may be linked to this one, read where the
    # link is followed -- on a host too, when it checks offline.
    config.register_index_attribute('support_links', sync=True,
                                    object_types=token_types)
    # Register object to backend.
    class_getter = token.get_class
    class_getter_args = {'TOKEN_TYPE' : 'token_type'}
    backend.register_object_type(object_type="token",
                                dir_name_extension=token_dir_extension,
                                class_getter=class_getter,
                                class_getter_args=class_getter_args,
                                index_rebuild_func=index_rebuild,
                                path_getter=path_getter)

def register_sync_settings():
    """ Register sync settings. """
    config.register_object_sync(host_type="node", object_type="token")
    config.register_object_sync(host_type="host", object_type="token")

@match_class_typing
class Token(OTPmeObject):
    """ Generic OTPme token object. """
    commands = commands

    # RFC 8176 Authentication Methods References (amr) values that
    # describe how this token type authenticates the user. Read by the
    # OIDC ID Token builder to populate the ``amr`` claim. Subclasses
    # override per token type; e.g. fido2 emits ``["hwk", "user"]``.
    # Default is single-factor password-equivalent so an un-overridden
    # token (a fresh / minimal subclass) still produces a valid claim
    # instead of silently emitting nothing.
    oidc_amr_values = ['pwd']

    @classmethod
    def get_token_memberships(cls, object_type, object_uuid):
        """ The objects of <object_type> of our site the token is in, as
        (uuid, token options, login interfaces) -- what delete() takes
        the token out of and restore_object_data() puts it back in. """
        result = backend.search(object_type=object_type,
                                attribute="token",
                                value=object_uuid,
                                realm=config.realm,
                                site=config.site)
        memberships = []
        for x in result:
            x_object = backend.get_object(uuid=x)
            try:
                x_token_opts = x_object.token_options[object_uuid]
            except KeyError:
                x_token_opts = None
            try:
                x_token_login_interfaces = x_object.token_login_interfaces[object_uuid]
            except KeyError:
                x_token_login_interfaces = []
            memberships.append((x, x_token_opts, x_token_login_interfaces))
        return memberships

    @classmethod
    def get_backup_data(cls, object_id, object_uuid, object_config, file_content):
        file_content['token_roles'] = cls.get_token_memberships("role", object_uuid)
        file_content['token_groups'] = cls.get_token_memberships("group", object_uuid)
        # delete() takes the token out of its access groups as well, and
        # a restore that did not know them left it out of them for good.
        file_content['token_accessgroups'] = cls.get_token_memberships("accessgroup",
                                                                    object_uuid)
        return file_content

    @classmethod
    def restore_object_data(cls, object_id, object_uuid, object_data, callback):
        token = backend.get_object(object_id)
        if token:
            owner = backend.get_object(uuid=token.owner_uuid)
            if token.uuid not in owner.tokens:
                owner.tokens.append(token.uuid)
                owner._write()
        token_groups = object_data['token_groups']
        for x in token_groups:
            x_group_uuid = x[0]
            x_token_opts = x[1]
            x_token_login_interfaces = x[2]
            x_group = backend.get_object(uuid=x_group_uuid)
            if not x_group:
                msg = _("Unknown group: {x_group_uuid}")
                msg = msg.format(x_group_uuid=x_group_uuid)
                return callback.error(msg)
            x_group.add_token(token_path=object_id.rel_path,
                            token_options=x_token_opts,
                            login_interfaces=x_token_login_interfaces,
                            callback=callback,
                            force=True,
                            changelog=False,
                            verify_acls=False)
        token_roles = object_data['token_roles']
        for x in token_roles:
            x_role_uuid = x[0]
            x_token_opts = x[1]
            x_token_login_interfaces = x[2]
            x_role = backend.get_object(uuid=x_role_uuid)
            if not x_role:
                msg = _("Unknown role: {x_role_uuid}")
                msg = msg.format(x_role_uuid=x_role_uuid)
                return callback.error(msg)
            x_role.add_token(token_path=object_id.rel_path,
                            token_options=x_token_opts,
                            login_interfaces=x_token_login_interfaces,
                            callback=callback,
                            force=True,
                            changelog=False,
                            verify_acls=False)
        # Not in what was backed up before the access groups were.
        token_accessgroups = object_data.get('token_accessgroups') or []
        for x in token_accessgroups:
            x_ag_uuid = x[0]
            x_token_opts = x[1]
            x_token_login_interfaces = x[2]
            x_ag = backend.get_object(uuid=x_ag_uuid)
            if not x_ag:
                msg = _("Unknown access group: {x_ag_uuid}")
                msg = msg.format(x_ag_uuid=x_ag_uuid)
                return callback.error(msg)
            # Only this token, the way delete() took it out: the tokens
            # an SSO portal manages beside it are in there still.
            x_ag.add_token(token_path=object_id.rel_path,
                            token_options=x_token_opts,
                            login_interfaces=x_token_login_interfaces,
                            skip_portal_token=True,
                            callback=callback,
                            force=True,
                            changelog=False,
                            verify_acls=False)

    def __init__(
        self,
        object_id: Union[oid.OTPmeOid,None]=None,
        user: Union[str,None]=None,
        name: Union[str,None]=None,
        owner_uuid: Union[str,None]=None,
        path: Union[str,None]=None,
        realm: Union[str,None]=None,
        site: Union[str,None]=None,
        dummy: bool=False,
        **kwargs,
        ):
        # Set our type (used in parent class)
        self.type = "token"

        self.mode = None
        self.sso_deploy = None
        # Whether the user may manage the token in the SSO portal. Off,
        # the portal may only delete it. See enable_portal_mgmt().
        self.portal_mgmt = True

        # Needed for set_path in parent class init.
        self.rel_path = None
        self.owner_uuid = None
        if owner_uuid:
            self.owner_uuid = owner_uuid
        elif user and not dummy:
            self.owner = user

        # Call parent class init.
        super().__init__(object_id=object_id,
                                        realm=realm,
                                        site=site,
                                        name=name,
                                        path=path,
                                        dummy=dummy,
                                        **kwargs)


        # Init global token variables but do not override when set in child
        # class.
        self.token_type = None
        self.pass_type = None
        # What its owner calls the thing this token lives on: "My
        # Pixel", "work key". Free text, and deliberately not the token
        # name -- the name has to survive LDAP, file systems and URL
        # paths, so the portal derives it from this and keeps the
        # spaces and the capitals here.
        #
        # On every token type, not just the ones the SSO portal hands
        # out today: the portal shows this in its lists, the promote
        # dialog offers it as the name for the token it displaces, and
        # a type that has nowhere to put it drops back to whatever the
        # description happens to say.
        self.device_name = None
        # Whether a failed attempt against this token is worth counting
        # towards the accessgroup's max_fail. True for a token whose
        # secret somebody could arrive at by trying: a password, or an
        # OTP short enough to guess (RFC 4226 asks for throttling on
        # exactly that). False for anything cryptographic or bound to a
        # server-issued challenge, where repeated attempts get an
        # attacker no closer and counting them would hand anybody a way
        # to lock the account.
        #
        # Default False, so a token type that forgets to say loses the
        # throttling rather than gaining a lockout lever it did not ask
        # for. AuthHandler reads this instead of guessing from
        # pass_type; see get_user_tokens().
        self.count_fails = False
        self.otp_type = None
        self.allow_offline = None
        self.offline_expiry = None
        self.offline_unused_expiry = None
        self.keep_session = None
        self.sync_offline_otps = None
        self.sync_offline_token_counter = None
        self.counter_sync_time = None
        self.auth_script = None
        self.auth_script_options = None
        self.auth_script_enabled = None
        self.destination_token = None
        self.sftoken = None
        self.second_factor_token = None
        self.second_factor_token_enabled = False
        self.pin = None
        self.pin_len = 0
        self.pin_enabled = None
        self.pin_mandatory = None
        self.need_password = False
        self.send_password = False
        # False means token type does not have a password.
        self.password_hash = False
        self.nt_hash = None
        self.mschap_enabled = None
        self.supported_hardware_tokens = []
        self.smartcard_id = None
        self.client_options = []
        self.used_otp_salt = None
        self.signatures = {}
        self.valid_token_options = []
        self.supports_qrcode = False
        self.offline_pinnable = False
        self.support_dot1x = False
        self.dot1x_secret = None
        # May a link token point at this one?
        #
        # Off unless a type says otherwise. What makes a token linkable
        # is that its credential is a secret the server checks on its
        # own: whoever presents it verifies, no matter which token the
        # accessgroup was assigned to. A credential bound to its owner
        # at registration time -- a WebAuthn user handle, a tiqr
        # identity enrolled in somebody's phone -- can never answer for
        # another user, so linking it would build something that cannot
        # work and only fails at the first login.
        self.support_links = False

        self.track_last_used = True
        self.acl_inheritance_enabled = True

        self.temp_password_expire = 0.0
        self._temp_password_hash = None
        self.temp_nt_hash = None
        self.user_acls = []
        self.token_acls = []
        self.creator_acls = []
        self.dynamic_groups = []

        self._sync_fields = {
                    'host'  : {
                        'trusted'  : [
                            "OWNER",
                            "PASS_TYPE",
                            "TOKEN_TYPE",
                            "EXTENSIONS",
                            "USED_OTP_SALT",
                            "OBJECT_CLASSES",
                            "CROSS_SITE_LINKS",
                            "DESTINATION_TOKEN",
                            "DYNAMIC_GROUPS",
                            ]
                        },

                    'node'  : {
                        'untrusted'  : [
                            "OWNER",
                            "PASS_TYPE",
                            "TOKEN_TYPE",
                            "EXTENSIONS",
                            "USED_OTP_SALT",
                            "KEEP_SESSION",
                            "OBJECT_CLASSES",
                            "CROSS_SITE_LINKS",
                            "DESTINATION_TOKEN",
                            "DYNAMIC_GROUPS",
                            "CONFIG_PARAMS:allow_temp_passwords",
                            "CONFIG_PARAMS:vlans",
                            # Says more than its user about what is
                            # changed with it, on another site as well.
                            "CONFIG_PARAMS:sign_changes",
                            ]
                        },
                    }

    def _set_name(self, name: str):
        """ Set object name. """
        # Make sure name is lowercase.
        self.name = name.lower()
        if self.rel_path:
            self.owner = self.rel_path.split("/")[0]

    def set_oid(self, new_oid: Union[oid.OTPmeOid,None]=None, **kwargs):
        """ Set our OID. """
        if not new_oid:
            new_oid = oid.OTPmeOid(object_type=self.type,
                                    realm=self.realm,
                                    site=self.site,
                                    user=self.owner,
                                    path=self.path,
                                    name=self.name)
        super().set_oid(new_oid=new_oid, **kwargs)

    def set_path(self):
        """ Set object path. """
        if not self.owner:
            return
        self.path = f"/{self.realm}/{self.site}/{self.owner}/{self.name}"
        self.rel_path = f"{self.owner}/{self.name}"

    def upgrade_to_2(self, object_config):
        """ Version 2: the info has purposes, see upgrade_info_config(). """
        self.upgrade_info_config(object_config)

    def downgrade_to_1(self, object_config):
        """ A peer of version 1 knows no purposes of the info. """
        self.downgrade_info_config(object_config)

    def _get_object_config(self, token_config: Union[dict,None]=None):
        """ Get object config dict. """
        token_base_config = {
                        'TOKEN_TYPE'                : {
                                                        'var_name'  : 'token_type',
                                                        'type'      : str,
                                                        'required'  : True,
                                                    },

                        'PASS_TYPE'                 : {
                                                        'var_name'  : 'pass_type',
                                                        'type'      : str,
                                                        'required'  : True,
                                                    },

                        'DEVICE_NAME'               : {
                                                        'var_name'  : 'device_name',
                                                        'type'      : str,
                                                        'required'  : False,
                                                    },

                        'OWNER'                     : {
                                                        'var_name'  : 'owner_uuid',
                                                        'type'      : 'uuid',
                                                        'required'  : True,
                                                    },

                        'AUTH_SCRIPT'               : {
                                                        'var_name'  : 'auth_script',
                                                        'type'      : 'uuid',
                                                        'required'  : False,
                                                    },

                        'AUTH_SCRIPT_OPTIONS'       : {
                                                        'var_name'  : 'auth_script_options',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'AUTH_SCRIPT_ENABLED'       : {
                                                        'var_name'  : 'auth_script_enabled',
                                                        'type'      : bool,
                                                        'required'  : False,
                                                    },

                        'ALLOW_OFFLINE'             : {
                                                        'var_name'  : 'allow_offline',
                                                        'type'      : bool,
                                                        'required'  : False,
                                                    },

                        'OFFLINE_EXPIRY'            : {
                                                        'var_name'  : 'offline_expiry',
                                                        'type'      : int,
                                                        'required'  : None,
                                                    },

                        'OFFLINE_UNUSED_EXPIRY'     : {
                                                        'var_name'  : 'offline_unused_expiry',
                                                        'type'      : int,
                                                        'required'  : False,
                                                    },

                        'KEEP_SESSION'              : {
                                                        'var_name'  : 'keep_session',
                                                        'type'      : bool,
                                                        'required'  : False,
                                                    },

                        'MODE'                      : {
                                                        'var_name'  : 'mode',
                                                        'type'      : str,
                                                        'required'  : False,
                                                    },

                        'USED_OTP_SALT'            : {
                                                        'var_name'  : 'used_otp_salt',
                                                        'type'      : str,
                                                        'required'  : False,
                                                        'encryption': config.disk_encryption,
                                                    },

                        'TEMP_PASSWORD_HASH'        : {
                                                        'var_name'      : '_temp_password_hash',
                                                        'type'          : str,
                                                        'required'      : False,
                                                        'encryption'    : config.disk_encryption,
                                                    },

                        'TEMP_PASSWORD_HASH_PARAMS' : {
                                                        'var_name'      : 'temp_password_hash_params',
                                                        'type'          : list,
                                                    },

                        'TEMP_NT_HASH'              : {
                                                        'var_name'      : 'temp_nt_hash',
                                                        'type'          : str,
                                                        'required'      : False,
                                                        'encryption'    : config.disk_encryption,
                                                    },

                        'TEMP_PASSWORD_EXPIRY'      : {
                                                        'var_name'      : 'temp_password_expire',
                                                        'type'          : float,
                                                        'force_type'    : True,
                                                        'required'      : False,
                                                    },

                        'DYNAMIC_GROUPS'            : {
                                                        'var_name'      : 'dynamic_groups',
                                                        'type'          : list,
                                                        'required'      : False,
                                                    },

                        'SSO_DEPLOY'                : {
                                                        'var_name'      : 'sso_deploy',
                                                        'type'          : [str,bool],
                                                        'required'      : False,
                                                    },

                        'PORTAL_MGMT'               : {
                                                        'var_name'      : 'portal_mgmt',
                                                        'type'          : bool,
                                                        'required'      : False,
                                                        # Tokens from before it.
                                                        'default'       : True,
                                                    },
                        }

        object_config = {}
        # Merge token config with base token config.
        for i in token_base_config:
            if i in token_config:
                conf = token_config[i]
                token_config.pop(i)
            else:
                conf = token_base_config[i]
                object_config[i] = conf

        for i in token_config:
            object_config[i] = token_config[i]

        return object_config

    @property
    def temp_password_hash(self):
        if self.temp_password_expire is None:
            return
        now = time.time()
        if now >= self.temp_password_expire:
            return
        return self._temp_password_hash

    @temp_password_hash.setter
    def temp_password_hash(self, pass_hash: str):
        self._temp_password_hash = pass_hash

    def get_offline_config(self, second_factor_usage: bool=False):
        """
        Get offline config of token. this method should be overridden by the
        child class
        """
        # Make sure our object config is up-to-date.
        self.update_object_config()
        # Get a copy of our object config.
        offline_config = self.object_config.copy()
        # Default setting is that this token needs offline encryption.
        need_encryption = True
        offline_config['NEED_OFFLINE_ENCRYPTION'] = need_encryption
        return offline_config

    def get_parent_uuid(self):
        """ The parent of a token is its owner (see get_parent_object()). """
        return "user", self.owner_uuid

    def get_sftoken(self, **kwargs):
        """ Get second factor token instance. """
        if not self.second_factor_token:
            msg = (_("No second factor token configured."))
            raise OTPmeException(msg)
        # Try to get pre set sftoken (e.g. when used offline).
        sftoken = self.sftoken
        # Load offline token if needed.
        if not sftoken:
            sftoken = backend.get_object(object_type="token",
                                uuid=self.second_factor_token)
            if not sftoken:
                msg = _("Uuuh, second factor token '{sf_token}' does not exists.")
                msg = msg.format(sf_token=self.second_factor_token)
                raise OTPmeException(msg)
            if not sftoken.pass_type in self.valid_2f_pass_types:
                msg = _("Uuuh, second factor token '{sf_token_path}' is not a valid second factor token.")
                msg = msg.format(sf_token_path=sftoken.rel_path)
                raise OTPmeException(msg)
        # Set tokens offline status.
        sftoken.offline = self.offline
        return sftoken

    def split_password(self, password: str):
        """ Split off password, OTP, PIN etc. """
        pin_len = 0
        otp_len = 0
        pin = None
        otp = None
        static_pass = None
        # If this is a OTP token get OTP len from it to cut
        # off OTP from static password/PIN.
        if self.pass_type == "otp":
            otp_len = self.otp_len
            if self.pin_enabled:
                pin_len = self.pin_len

        if self.second_factor_token and self.second_factor_token_enabled:
            # Try to load second factor token.
            sftoken = self.get_sftoken()
            # Handle OTP second factor token.
            if sftoken.pass_type == "otp":
                # Get OTP len of second factor token.
                otp_len = sftoken.otp_len
                if sftoken.pin_mandatory:
                    pin_len = sftoken.pin_len

        # Check if we have to cut off a OTP/PIN from the password.
        if otp_len is not None:
            if otp_len > 0:
                cutoff_len = otp_len
                if pin_len is not None:
                    if pin_len > 0:
                        cutoff_len += pin_len
                # Get OTP part of the password.
                pin = password[-cutoff_len:-otp_len]
                # Get OTP part of the password.
                otp = password[-otp_len:]
                # Get SSH key pass part from password.
                static_pass = password[:-cutoff_len]
            else:
                static_pass = password
        else:
            static_pass = password

        result = {
                'pin'   : pin,
                'otp'   : otp,
                'pass'  : static_pass,
                }

        return result

    def get_hash_args(self, hash_type: Union[str,None]=None):
        """ Get password hash arguments from config. """
        if hash_type is None:
            hash_type = self.get_config_parameter('default_pw_hash_type')
        hash_opts = config.get_hash_type_config_opts(hash_type)
        hash_args = {'hash_type':hash_type}
        for x_opt in hash_opts:
            x_arg = hash_opts[x_opt]['argument']
            x_val = self.get_config_parameter(x_opt)
            if x_val is None:
                x_val = hash_opts[x_opt]['default']
            hash_args[x_arg] = x_val
        # Generate salt used for password hashing.
        salt = stuff.gen_secret(16)
        hash_args['salt'] = salt
        return hash_args

    def gen_password_hash(self, password: str, quiet: bool=True):
        hash_args = self.password_hash_params
        password_hash = otpme_pass.gen_pass_hash(username=self.owner,
                                                password=password,
                                                quiet=quiet,
                                                hash_args=hash_args)['hash']
        return password_hash

    def gen_password(self):
        """ Generate password based on assigend policy settings. """
        pass_len = self.get_config_parameter("default_static_pass_len")
        owner = backend.get_object(uuid=self.owner_uuid)
        result = owner.get_policies(policy_type="password",
                                        return_type="instance")
        require_lowercase = True
        require_uppercase = True
        require_number = True
        require_special = False
        exclude_chars = None
        if result:
            pass_policy = result[0]
            require_lowercase = bool(pass_policy.require_lowercase)
            require_uppercase = bool(pass_policy.require_uppercase)
            require_number = bool(pass_policy.require_number)
            require_special = bool(pass_policy.require_special)
        if require_special:
            password_allowed_chars = owner.get_config_parameter("password_allowed_chars")
            allowed = stuff.parse_allowed_chars(password_allowed_chars)
            pwgen_symbols = set(string.punctuation)
            disallowed = pwgen_symbols - allowed
            if disallowed:
                exclude_chars = ''.join(disallowed)
        new_pass = stuff.gen_password(pass_len,
                                    require_lowercase=require_lowercase,
                                    require_uppercase=require_uppercase,
                                    require_number=require_number,
                                    require_special=require_special,
                                    exclude_chars=exclude_chars)
        return new_pass

    @check_acls(['upgrade_pass_hash'])
    @backend.transaction
    @audit_log()
    @object_changelog("upgrade password hash {hash_type}")
    def upgrade_pass_hash(
        self,
        hash_type: Union[str,None]=None,
        hash_args: Union[dict,None]=None,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Upgrade password hash. """
        if hash_args is None:
            hash_args = self.get_hash_args(hash_type=hash_type)
        else:
            hash_args['hash_type'] = hash_type
        try:
            hash_data = otpme_pass.gen_pass_hash(username=self.owner,
                                        password=self.password_hash,
                                        hash_args=[hash_args])
        except OTPmeException as e:
            msg = _("Failed to upgrade password hash: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)
        except Exception as e:
            log_msg = _("Failed to upgrade password hash: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            logger.critical(log_msg)
            msg = _("Internal server error.")
            return callback.error(msg)
        self.password_hash = hash_data.pop('hash')
        self.password_hash_params += hash_data['hash_args']
        return self._cache(callback=callback)

    def _gen_mschap(
        self,
        password: Union[str,None]=None,
        password_hash: Union[str,None]=None,
        callback: JobCallback=default_callback,
        ):
        """ Generate MSCHAP challenge response stuff for testing. """
        from otpme.lib import mschap_util
        return_msg = ""
        if password:
            return_msg = f"PASSWORD: {password}\n"
            password_hash = stuff.gen_nt_hash(password)
        nt_key, \
        challenge, \
        response = mschap_util.generate(self.name, password_hash)
        return_msg = f"{return_msg}NT_KEY: {nt_key}\nMSCHAP_CHALLENGE: {challenge}\nMSCHAP_RESPONSE: {response}"
        return callback.ok(return_msg)

    @cli.check_rapi_opts()
    @check_acls(acls=['find:shares'])
    def find_shares(
        self,
        **kwargs,
        ):
        """ Return list with all shares this token has accces to. """
        return self.get_shares(**kwargs)

    def get_shares(
        self,
        return_type: str="path",
        skip_disabled: bool=False,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        search_attrs = {
                        'token'             : {'or_values':[self.uuid]},
                        'root_mount_token'  : {'or_values':[self.uuid]},
                        'no_mount_token'    : {'or_values':[self.uuid]},
                    }
        token_shares = backend.search(object_type="share",
                                    attributes=search_attrs,
                                    return_type="instance")
        token_roles = self.get_roles(return_type="uuid", recursive=True)
        if token_roles:
            search_attrs = {
                            'role' : {'values':token_roles},
                        }
            token_shares += backend.search(object_type="share",
                                        attributes=search_attrs,
                                        return_type="instance")
        result = []
        for share in token_shares:
            if skip_disabled:
                if not share.enabled:
                    continue
            if return_type == "instance":
                result.append(share)
            elif return_type == "read_oid":
                result.append(share.oid.read_oid)
            elif return_type == "full_oid":
                result.append(share.oid.full_oid)
            elif return_type == "uuid":
                result.append(share.uuid)
            elif return_type == "name":
                # Same rule as every other list command: the site only
                # when it is not ours.
                if share.site != config.site:
                    result.append(f"{share.site}/{share.name}")
                else:
                    result.append(share.name)
            elif return_type == "path":
                result.append(share.share_id)
            else:
                msg = _("Invalid return type: {return_type}")
                msg = msg.format(return_type=return_type)
                if _caller == "API":
                    raise OTPmeException(msg)
                return callback.error(msg)
        if _caller == "API":
            return result
        return callback.ok("\n".join(result))

    @cli.check_rapi_opts()
    @check_acls(acls=['find:hosts'])
    def find_hosts(
        self,
        **kwargs,
        ):
        """ Return list with all hosts this token is assigned to. """
        return self.get_hosts(**kwargs)

    def get_hosts(
        self,
        return_type: str="name",
        skip_disabled: bool=False,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        search_attr = {
                    'token' : {
                        'value'     : self.uuid,
                        },
                    }
        if skip_disabled:
            search_attr['enabled'] = {}
            search_attr['enabled']['value'] = True
        return_attributes = ['uuid', return_type]
        hosts_search_result = backend.search(object_type="host",
                                    attributes=search_attr,
                                    return_attributes=return_attributes)
        result = []
        for uuid in hosts_search_result:
            x_result = hosts_search_result[uuid][return_type]
            if x_result in result:
                continue
            result.append(x_result)

        result.sort()

        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)
        return callback.ok(result)

    @cli.check_rapi_opts()
    @check_acls(acls=['find:nodes'])
    def find_nodes(
        self,
        **kwargs,
        ):
        """ Return list with all nodes this token is assigned to. """
        return self.get_nodes(**kwargs)

    def get_nodes(
        self,
        return_type: str="name",
        skip_disabled: bool=False,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        search_attr = {
                    'token' : {
                        'value'     : self.uuid,
                        },
                    }
        if skip_disabled:
            search_attr['enabled'] = {}
            search_attr['enabled']['value'] = True
        return_attributes = ['uuid', return_type]
        nodes_search_result = backend.search(object_type="node",
                                    attributes=search_attr,
                                    return_attributes=return_attributes)
        result = []
        for uuid in nodes_search_result:
            x_result = nodes_search_result[uuid][return_type]
            if x_result in result:
                continue
            result.append(x_result)

        result.sort()

        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)
        return callback.ok(result)

    @cli.check_rapi_opts()
    @check_acls(acls=['find:roles'])
    def find_roles(
        self,
        **kwargs,
        ):
        """ Return list with all roles this token is in. """
        return self.get_roles(**kwargs)

    def get_roles(
        self,
        return_type: str="name",
        recursive: bool=False,
        _caller: str="API",
        skip_disabled: bool=True,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Return list with all roles this token is in. """
        search_attr = {
                    'token' : {
                        'value'     : self.uuid,
                        },
                    }
        if skip_disabled:
            search_attr['enabled'] = {}
            search_attr['enabled']['value'] = True
        return_attributes = ['uuid', 'site', return_type]
        roles_search_result = backend.search(object_type="role",
                                    attributes=search_attr,
                                    return_attributes=return_attributes)
        result = []
        for uuid in roles_search_result:
            if return_type == "name":
                x_result = roles_search_result[uuid]['name']
                x_site = roles_search_result[uuid]['site']
                if x_site != config.site:
                    x_result = f"{x_site}/{x_result}"
            else:
                x_result = roles_search_result[uuid][return_type]
            if x_result in result:
                continue
            result.append(x_result)

        # Get roles recursive.
        if recursive:
            for uuid in roles_search_result:
                # A disabled role grants nothing, and passes nothing on
                # of the roles it is in. Neither if it is not the one
                # the token is in itself.
                role_roles = get_roles(role_uuid=uuid,
                                        parent=True,
                                        recursive=True,
                                        skip_disabled=skip_disabled,
                                        return_attributes=return_attributes)
                for x_role_data in role_roles:
                    if return_type == "name":
                        x_result = x_role_data['name']
                        x_site = x_role_data['site']
                        if x_site != config.site:
                            x_result = f"{x_site}/{x_result}"
                    else:
                        x_result = x_role_data[return_type]
                    if x_result in result:
                        continue
                    result.append(x_result)

        result.sort()

        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)
        return callback.ok(result)

    def _get_access_groups(self, include_roles: bool=True):
        """ Return list with all access groups this token is in. """
        # Get access groups.
        all_groups = backend.search(realm=self.realm,
                                    attribute="name",
                                    value="*",
                                    object_type="accessgroup",
                                    return_type="instance")
        token_groups = []
        for group in all_groups:
            # Check if token is in access group.
            if self.uuid in group.tokens:
                token_groups.append(group)
                continue

            if not include_roles:
                continue

            # Check if token is one of access group's roles.
            for uuid in group.roles:
                role = backend.get_object(object_type="role", uuid=uuid)
                # Skip orphan roles.
                if not role:
                    continue
                if not role.enabled:
                    log_msg = _("Ignoring access groups of disabled role '{role_name}' for token: {token_path}", log=True)[1]
                    log_msg = log_msg.format(role_name=role.name, token_path=self.rel_path)
                    logger.debug(log_msg)
                    continue
                if self.uuid in role.tokens:
                    token_groups.append(group)
                    break
                # Check child roles too.
                child_roles = role.get_roles(return_type="instance",
                                            skip_disabled=True,
                                            recursive=True)
                for child_role in child_roles:
                    if self.uuid in child_role.tokens:
                        token_groups.append(group)
                        break
        return token_groups

    @cli.check_rapi_opts()
    def get_access_groups(
        self,
        include_roles: bool=True,
        return_type: str="name",
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Return list with all access groups this token is in (cached) """
        token_groups = self._get_access_groups(include_roles=include_roles)
        result = []
        group_uuids = []
        for g in token_groups:
            group_uuids.append(g.uuid)
            if return_type == "instance":
                result.append(g)
            elif return_type == "uuid":
                result.append(g.uuid)
            elif return_type == "rel_path":
                result.append(g.oid.rel_path)
            elif return_type == "read_oid":
                result.append(g.oid.read_oid)
            elif return_type == "full_oid":
                result.append(g.oid.full_oid)
            elif return_type == "name":
                if g.site == config.site:
                    group_name = g.name
                else:
                    group_name = f"{g.site}/{g.name}"
                result.append(group_name)

        result.sort()

        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)
        return callback.ok(result)

    @cli.check_rapi_opts()
    @check_acls(acls=['find:groups'])
    def find_groups(
        self,
        **kwargs,
        ):
        """ Return list with all groups this token is in. """
        return self.get_groups(**kwargs)

    @cli.check_rapi_opts()
    @check_acls(acls=['find:accessgroups'])
    def find_accessgroups(
        self,
        **kwargs,
        ):
        """ Return list with all access groups this token is in.

        The ACL cannot sit on get_access_groups(): a login asks that one
        while it is still deciding who the caller is.
        """
        return self.get_access_groups(**kwargs)

    def get_groups(
        self,
        include_roles: bool=True,
        return_type: str="uuid",
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Return list with all groups this token is in (cached) """
        # Get groups this token is assiged to.
        token_groups = backend.search(realm=self.realm,
                                    object_type="group",
                                    attribute="token",
                                    value=self.uuid,
                                    return_type=return_type)
        if not include_roles:
            if _caller == "RAPI":
                token_groups = ",".join(token_groups)
            if _caller == "CLIENT":
                token_groups = "\n".join(token_groups)
            return callback.ok(token_groups)
        # Get roles this token is assigned to, without the disabled ones.
        token_roles = self.get_roles(return_type="uuid", recursive=True)
        if not token_roles:
            return token_groups
        # Get groups, token roles are assigned to.
        token_groups += backend.search(object_type="group",
                                    attribute="role",
                                    values=token_roles,
                                    return_type=return_type)
        if _caller == "RAPI":
            token_groups = ",".join(token_groups)
        if _caller == "CLIENT":
            token_groups = "\n".join(token_groups)
        return callback.ok(token_groups)

    @property
    def owner(self):
        """ Return name of token owner. """
        if not self.owner_uuid:
            return
        user_name = stuff.get_username_by_uuid(self.owner_uuid)
        return user_name

    @owner.setter
    def owner(self, owner_name: str):
        """ Set name of token owner. """
        if owner_name is None:
            return
        self.owner_uuid = stuff.get_user_uuid(owner_name)

    def is_admin(
        self,
        check_admin_user: bool=True,
        check_admin_role: bool=True,
        ):
        """ Check if the token has admin priviledges """
        if check_admin_user:
            if self.is_superuser():
                return True

        if check_admin_role:
            # Check if the token is in site admin role.
            result = backend.search(attribute="uuid",
                                    value=config.admin_role_uuid,
                                    object_type="role",
                                    return_type="instance")
            if result:
                admin_role = result[0]
                if self.uuid in admin_role.tokens:
                    return True
        return False

        # This point should never be reached.
        msg = (_("WARNING: You may have hit a BUG of Token().is_admin()."))
        raise OTPmeException(msg)

    def is_superuser(self):
        """ Whether this is the admin token of the site.

        More than is_admin(): a token in the ADMIN role is an admin, but
        only the admin token of the site is the superuser. It needs no
        ACL at all (otpme_acl.check_acls()), and a few things are left
        to it alone, such as config parameters registered with
        superuser_only.
        """
        return self.uuid == config.admin_token_uuid

    def gen_used_hash(self, data: str):
        """ Generate SHA-256 hash for used OTP/counter, salted with the
        per-token used_otp_salt (encrypted-at-rest in the token
        config). Used to detect replay of already-consumed OTPs. """
        used_salt = self.used_otp_salt
        if not used_salt:
            msg = _("Cannot gen used hash without used_otp_salt: {token}")
            msg = msg.format(token=self.rel_path)
            raise ValueError(msg)
        used_hash = stuff.gen_sha256(data + used_salt)
        return used_hash

    def _get_used_otps(self):
        """ Get used OTPs of this token. """
        # Check for replacement method when beeing offline (e.g. offline tokens)
        if self.offline:
            try:
                get_method = config.offline_methods['get_used_otps'][self.oid.read_oid]
            except KeyError as err:
                msg = _("Unable to get offline used OTPs method.")
                raise OTPmeException(msg) from err
            # Not known which OTPs were used, each would be new: no login.
            try:
                used_otps = get_method(self.oid)
            except Exception as e:
                msg, log_msg = _("Failed to get used OTPs (offline): {e}", log=True)
                logger.critical(log_msg.format(e=e))
                raise OTPmeException(msg.format(e=e)) from e
        else:
            used_otps = backend.search(object_type="used_otp",
                                        attribute="token_uuid",
                                        value=self.uuid,
                                        return_type="instance")
        return used_otps

    #def __get_used_otps(self):
    #    """ Get used OTPs of this token. """
    #    # Check for replacement method when beeing offline (e.g. offline tokens)
    #    read_method = backend.read_config
    #    get_method = backend.get_used_otps
    #    if self.offline:
    #        try:
    #            read_method = config.offline_methods['read_config'][self.oid.read_oid]
    #        except:
    #            pass
    #        try:
    #            get_method = config.offline_methods['get_used_otps'][self.oid.read_oid]
    #        except:
    #            pass

    #    used_otps = {}
    #    for used_otp_hash in get_method(self.oid):
    #        otp_oid = oid.get(object_type="used_otp",
    #                            realm=self.realm,
    #                            site=self.site,
    #                            token_uuid=self.uuid,
    #                            pass_hash=used_otp_hash)

    #        # Try to get object config from backend.
    #        object_config = read_method(object_id=otp_oid)

    #        # Skip missing objects.
    #        # FIXME: Normally this should not happen. Should we log it?
    #        if not object_config:
    #            continue

    #        used_otps[otp_oid] = {}
    #        used_otps[otp_oid]['used_otp_hash'] = used_otp_hash
    #        used_otps[otp_oid]['object_config'] = object_config

    #    return used_otps

    def is_used_otp(self, otp: str):
        """ Check if given OTP is already used. """
        # Check for replacement method when beeing offline (e.g. offline tokens)
        delete_method = backend.delete_object
        if self.offline:
            try:
                delete_method = config.offline_methods['delete_object'][self.oid.read_oid]
            except Exception:
                msg = _("Unable to get offline delete method.")
                raise OTPmeException(msg) from None

        # Indicates if OTP was already used.
        otp_was_used = False

        # Generate OTP hash.
        otp_hash = self.gen_used_hash(otp)

        # Get used OTPs.
        used_otps = self._get_used_otps()
        # Check if we got a already used OTP.
        for used_otp in used_otps:
            # Continue to next used OTP if this one has expired or was
            # outdated by a resync.
            if not self._used_otp_counts(used_otp, delete_method):
                continue

            # Check if used OTP sum matches OTP checksum.
            if otp_hash == used_otp.object_hash:
                log_msg = _("Found already used OTP: {token_path}", log=True)[1]
                log_msg = log_msg.format(token_path=self.rel_path)
                logger.warning(log_msg)
                otp_was_used = True
                break

        return otp_was_used

    def _used_otp_counts(self, used_otp, delete_method):
        """ Whether a used OTP still counts. One that has expired, or
        was used before the last token counter resync, is removed and
        does not. """
        remove_otp = False
        # Check if used OTP is expired.
        if time.time() > used_otp.expiry:
            log_msg = _("Removing expired used OTP from backend: {token_path}", log=True)[1]
            log_msg = log_msg.format(token_path=self.rel_path)
            logger.debug(log_msg)
            remove_otp = True
        # Check if token is outdated by token counter sync time (e.g. the
        # used OTP was used before the last token counter resync). Used
        # OTP may not have a sync time. This may happen e.g. if the token
        # was replaced by a new one and the previous one did not support
        # a sync time.
        elif self.counter_sync_time \
        and used_otp.sync_time is not None \
        and used_otp.sync_time < self.counter_sync_time:
            log_msg = _("Removing outdated (by token sync time) used OTP from backend: {token_path}", log=True)[1]
            log_msg = log_msg.format(token_path=self.rel_path)
            logger.debug(log_msg)
            remove_otp = True
        if not remove_otp:
            return True
        try:
            if self.offline:
                delete_method(used_otp.oid)
            else:
                used_otp.delete()
        except Exception as e:
            log_msg = _("Error removing used OTP '{used_otp}' from backend: {e}", log=True)[1]
            log_msg = log_msg.format(used_otp=used_otp, e=e)
            logger.critical(log_msg)
        return False

    def _add_used_otp(
        self,
        otp: str,
        expiry: float,
        sync_time: Union[float,None]=None,
        session_uuid: Union[str,None]=None,
        quiet: bool=True,
        locked: bool=False,
        ):
        """ Add OTP to list of already used OTPs for this token.

        This is what decides whether the OTP is used up, not
        is_used_otp() at the start of a verify: two requests with the
        same OTP both got past that before either wrote it, and both
        logged in. Looking and writing are one step under a lock now,
        held on the master node (ClusterLock) across the nodes of the
        site, on this host only when offline. The second one gets
        OTPAlreadyUsed.

        The lock falls back to this node for up to cluster_lock.MAX_TTL
        seconds after a master failover, and while the master cannot be
        reached: then two requests on two nodes may both log in. Known
        and accepted, a login must not stop for a failover, see
        otpme-cluster(1).

        <locked>: the caller holds a cluster lock of this token already
        (OTP push).
        """
        if not quiet:
            log_msg = _("Adding OTP to list of used OTPs.", log=True)[1]
            logger.debug(log_msg)

        # Generate OTP hash.
        otp_hash = self.gen_used_hash(otp)

        used_otp = UsedOTP(token_uuid=self.uuid,
                            object_hash=otp_hash,
                            expiry=expiry,
                            sync_time=sync_time,
                            session_uuid=session_uuid,
                            realm=config.realm,
                            site=config.site,
                            no_transaction=True)
        if self.offline:
            # One host: a flock is enough, and there is no master to ask.
            _lock = None
            if not locked:
                _lock = locking.acquire_lock(lock_type=USED_OTP_LOCK_TYPE,
                                            lock_id=self.uuid)
            try:
                if self.is_used_otp(otp):
                    raise OTPAlreadyUsed(_("OTP already used."))
                self._add_used_otp_offline(used_otp)
            finally:
                if _lock is not None:
                    _lock.release_lock()
            return
        # With fallback: a login does not wait for a master failover, it
        # locks on this node then (see cluster_lock.py).
        from otpme.lib.cluster_lock import ClusterLock
        _lock = None
        if not locked:
            _lock = ClusterLock(f"used_otp:{self.uuid}", fallback=True)
            _lock.acquire()
        try:
            # By its OID, read from disk: not a search, an answer of the
            # search cache may be from before another node wrote it.
            existing = backend.get_object(object_id=used_otp.oid,
                                        use_cache=False)
            if existing is not None \
            and self._used_otp_counts(existing, backend.delete_object):
                log_msg = _("Found already used OTP: {token_path}", log=True)[1]
                log_msg = log_msg.format(token_path=self.rel_path)
                logger.warning(log_msg)
                raise OTPAlreadyUsed(_("OTP already used."))
            self._add_used_otp_online(used_otp)
        finally:
            if _lock is not None:
                _lock.release()

    def _add_used_otp_offline(self, used_otp):
        try:
            add_method = config.offline_methods['add_used_otp'][self.oid.read_oid]
        except Exception:
            msg = _("Unable to get offline add used OTP method.")
            raise OTPmeException(msg) from None
        try:
            add_method(used_otp)
        except Exception as e:
            msg, log_msg = _("Failed to add used OTP (offline): {e}", log=True)
            logger.warning(log_msg.format(e=e))
            raise OTPmeException(msg.format(e=e)) from e

    def _add_used_otp_online(self, used_otp):
        # Not written, the OTP would be good again: no login with it. In
        # daemon mode add() gives back False on a backend error, it does
        # not raise.
        try:
            if used_otp.add() is False:
                raise OTPmeException("write returned no success")
        except Exception as e:
            msg, log_msg = _("Failed to add used OTP: {e}", log=True)
            logger.warning(log_msg.format(e=e))
            raise OTPmeException(msg.format(e=e)) from e

    def _add_token_counter(
        self,
        token_counter: int,
        session_uuid: Union[str,None]=None,
        ):
        """ Add token counter to shared list of this token. """
        if not isinstance(token_counter, int):
            raise OTPmeException("Need token_counter as <int>.")

        # Generate counter hash.
        try:
            counter_hash = self.gen_used_hash(str(token_counter))
        except Exception as e:
            msg = _("Failed to gen used hash: {token}")
            msg = msg.format(token=self.rel_path)
            raise OTPmeException(msg)

        # Get sync time.
        counter_sync_time = self.counter_sync_time
        if not counter_sync_time:
            counter_sync_time = time.time()

        _token_counter = TokenCounter(token_uuid=self.uuid,
                                    counter=token_counter,
                                    object_hash=counter_hash,
                                    sync_time=counter_sync_time,
                                    session_uuid=session_uuid,
                                    realm=config.realm,
                                    site=config.site,
                                    no_transaction=True)
        if self.offline:
            try:
                add_method = config.offline_methods['add_token_counter'][self.oid.read_oid]
            except Exception:
                msg = _("Unable to get offline add token counter method.")
                raise OTPmeException(msg) from None
            try:
                add_method(_token_counter)
            except Exception as e:
                msg = _("Failed to add offline token counter: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e
        else:
            # Not written, the counter stays where it was: no login. In
            # daemon mode add() gives back False on a backend error, it
            # does not raise.
            try:
                if _token_counter.add() is False:
                    raise OTPmeException("write returned no success")
            except AlreadyExists:
                pass
            except Exception as e:
                msg, log_msg = _("Failed to add token counter: {e}", log=True)
                logger.warning(log_msg.format(e=e))
                raise OTPmeException(msg.format(e=e)) from e

    def _get_token_counter(self):
        """ Get all token counters. """
        if self.offline:
            try:
                get_method = config.offline_methods['get_token_counter'][self.oid.read_oid]
            except Exception:
                msg = _("Unable to get offline token counter method.")
                raise OTPmeException(msg) from None
            token_counter =  get_method(self.oid)
        else:
            token_counter = backend.search(object_type="token_counter",
                                            attribute="token_uuid",
                                            value=self.uuid,
                                            return_type="instance")
        return token_counter

    def get_token_counter(self):
        """ Get the highest counter and remove all others. """
        # Check for replacement method when beeing offline (e.g. offline tokens)
        if self.offline:
            try:
                delete_method = config.offline_methods['delete_object'][self.oid.read_oid]
            except Exception:
                msg = _("Unable to get offline delete token counter method.")
                raise OTPmeException(msg) from None

        counter_list = self._get_token_counter()

        # Get highest counter and delete all others.
        prev_counter = None
        highest_counter_data = (0, -1)
        for token_counter in counter_list:
            if token_counter.sync_time >= highest_counter_data[0]:
                if token_counter.counter >= highest_counter_data[1]:
                    highest_counter_data = (token_counter.sync_time,
                                            token_counter.counter)
                    if prev_counter:
                        if self.offline:
                            delete_method(prev_counter.oid)
                        else:
                            prev_counter.delete()
                    prev_counter = token_counter
                    # Continue to prevent this counter from beeing deleted.
                    continue
            if self.offline:
                delete_method(token_counter.oid)
            else:
                token_counter.delete()

        # Check if counter from token config is higher than the highest
        # backend counter.
        try:
            config_counter = self.object_config['COUNTER']
        except KeyError:
            config_counter = None
        if isinstance(config_counter, int):
            if self.counter_sync_time >= highest_counter_data[0]:
                if config_counter > highest_counter_data[1]:
                    highest_counter_data = (self.counter_sync_time, config_counter)
        # Set highest counter from highest_counter_data.
        highest_counter = highest_counter_data[1]

        return highest_counter

    @check_acls(['view_all:pin'])
    def show_pin(
        self,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Show token PIN. """
        if not self.pin:
            return callback.error(_("No PIN saved for this token."))
        if run_policies:
            try:
                self.run_policies("show_pin",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        return callback.ok(self.pin)

    @check_acls(['enable:pin'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable PIN")
    def enable_pin(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable optional token PIN. """
        # Check if PIN is already enabled.
        if self.pin_enabled:
            return callback.error(_("PIN is already enabled for this token."))

        if not self.pin:
            return callback.error(_("No PIN saved for thist token."))

        msg = _("Enable PIN of token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_pin",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # Call child class method to do object specific stuff.
        try:
            if not self._enable_pin(pre=True, callback=callback, **kwargs):
                return callback.abort()
        except Exception:
            pass

        self.pin_enabled = True

        return self._cache(callback=callback)

    @check_acls(['disable:pin'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable PIN")
    def disable_pin(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable optional token PIN. """
        if self.pin_mandatory:
            return callback.error(_("PIN is mandatory for this token."))

        if not self.pin:
            return callback.error(_("No PIN saved for thist token."))

        # Check if PIN is already disabled.
        if not self.pin_enabled:
            return callback.error(_("PIN is already disabled for this token."))

        msg = _("Disable PIN of token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_pin",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # Call child class method to do object specific stuff.
        try:
            if not self._disable_pin(pre=True, callback=callback, **kwargs):
                return callback.abort()
        except Exception:
            pass

        self.pin_enabled = False

        return self._cache(callback=callback)

    @check_acls(['enable:sso_deploy'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable SSO deploy")
    def enable_sso_deploy(
        self,
        deploy_token_type: Union[str,bool]=True,
        run_policies: bool=True,
        force: bool=False,
        quiet: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable SSO token deploy. """
        if self.sso_deploy is None:
            msg = _("SSO deploy not supported by this token.")
            return callback.error(msg)

        # The type is checked before the question, so a typo is not
        # answered with a confirmation prompt first.
        if isinstance(deploy_token_type, str):
            token_types = config.get_sub_object_types("token")
            if deploy_token_type not in token_types:
                msg = _("Unknown token type: {token_type}")
                msg = msg.format(token_type=deploy_token_type)
                return callback.error(msg)

        # Only where nothing would change. The value is False, True (the
        # user picks the type at the portal) or the name of one type, so
        # enabling it again with another type is a change and goes
        # through -- there is no other command to move it.
        if self.sso_deploy == deploy_token_type:
            if isinstance(deploy_token_type, str):
                msg = _("SSO deploy of a '{token_type}' token is already enabled for this token.")
                msg = msg.format(token_type=deploy_token_type)
            else:
                msg = _("SSO deploy is already enabled for this token.")
            return callback.error(msg)

        # The portal deploys the SSO token only. Not refused: the name is
        # the one of the portal site, and the user may use another one.
        # Asked of the site of the token, which is the usual one.
        sso_token_name = self.get_config_parameter("default_sso_token_name")
        if sso_token_name and self.name != sso_token_name:
            msg = _("WARNING: The SSO portal of this site deploys only the token named '{sso_token_name}' (default_sso_token_name). A login with this token cannot deploy.")
            msg = msg.format(sso_token_name=sso_token_name)
            callback.send(msg)

        if isinstance(deploy_token_type, str):
            msg = _("Enable SSO deploy of a '{token_type}' token for token '{token_path}'?: ")
            msg = msg.format(token_type=deploy_token_type,
                            token_path=self.rel_path)
        else:
            msg = _("Enable SSO deploy for token '{token_path}'?: ")
            msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_sso_deploy",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        self.sso_deploy = deploy_token_type

        return self._cache(callback=callback)

    @check_acls(['disable:sso_deploy'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable SSO deploy")
    def disable_sso_deploy(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable SSO token deploy. """
        if self.sso_deploy is None:
            msg = _("SSO deploy not supported by this token.")
            return callback.error(msg)

        if not self.sso_deploy:
            return callback.error(_("SSO deploy is already disabled for this token."))

        msg = _("Disable SSO deploy for token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_sso_deploy",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        self.sso_deploy = False

        return self._cache(callback=callback)

    @check_acls(['enable:portal_mgmt'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable portal management")
    def enable_portal_mgmt(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Let the user manage the token in the SSO portal. """
        if self.portal_mgmt:
            return callback.error(_("Portal management is already enabled for this token."))
        msg = _("Enable portal management for token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()
        return self._set_portal_mgmt(True, run_policies=run_policies,
                                    callback=callback,
                                    _caller=_caller)

    @check_acls(['disable:portal_mgmt'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable portal management")
    def disable_portal_mgmt(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ The SSO portal may only delete the token, nothing else: not
        enable it again after an admin disabled it, not change its PIN,
        password or target, not deploy it again. """
        if not self.portal_mgmt:
            return callback.error(_("Portal management is already disabled for this token."))
        msg = _("Disable portal management for token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()
        return self._set_portal_mgmt(False, run_policies=run_policies,
                                    callback=callback,
                                    _caller=_caller)

    def _set_portal_mgmt(self, portal_mgmt, run_policies=True,
        callback=default_callback, _caller="API"):
        """ The shared part of enable/disable_portal_mgmt(), after the
        question. """
        if portal_mgmt:
            policy_hook = "enable_portal_mgmt"
        else:
            policy_hook = "disable_portal_mgmt"

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies(policy_hook,
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        self.portal_mgmt = portal_mgmt

        return self._cache(callback=callback)

    @check_acls(['enable:mschap'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable MSCHAP")
    def enable_mschap(
        self,
        run_policies: bool=True,
        force: bool=False,
        quiet: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable optional MSCHAP authentication. """
        if not force:
            if not self.password_hash:
                return callback.error(_("Token does not have a password."))

        # Check if MSCHAP is already enabled.
        if self.mschap_enabled:
            return callback.error(_("MSCHAP is already enabled for this token."))

        msg = _("Enable MSCHAP authentication of token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_mschap",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        self.mschap_enabled = True

        if not quiet:
            callback.send(_("You have to set the token password after enabling MSCHAP authentication."))

        return self._cache(callback=callback)

    @check_acls(['disable:mschap'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable MSCHAP")
    def disable_mschap(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable optional MSCHAP authentication. """
        if not self.password_hash:
            return callback.error(_("Token does not have a password."))

        # Check if MSCHAP is already disabled.
        if not self.mschap_enabled:
            return callback.error(_("MSCHAP is already disabled for this token."))

        msg = _("Disable MSCHAP authentication of token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_mschap",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        self.mschap_enabled = False
        return self._cache(callback=callback)

    @check_acls(['remove:nt_hash'])
    @object_lock()
    @audit_log()
    @object_changelog("remove NT hash")
    def remove_nt_hash(
        self,
        run_policies: bool=True,
        force: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Remove NT hash. """
        if not self.nt_hash:
            return callback.error(_("No NT hash set for this token."))

        if self.mschap_enabled:
            msg = _("You have to disable MSCHAP first.")
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_mschap",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        self.nt_hash = None

        return self._cache(callback=callback)

    @check_acls(['enable:offline'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable offline usage")
    def enable_offline(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable offline usage of this token. """
        # Check if token supports offline usage.
        if self.allow_offline is None:
            return callback.error(_("Offline usage not supported by this token."))

        # Check if offline usage is already enabled.
        if self.allow_offline:
            return callback.error(_("Offline usage already enabled for this token."))

        msg = _("Enable offline usage of token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_offline",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # Call child class method to do object specific stuff.
        try:
            if not self._enable_offline(pre=True, callback=callback, **kwargs):
                return callback.abort()
        except Exception:
            pass

        self.allow_offline = True
        self.update_index('allow_offline', self.allow_offline)

        # Call child class method to do object specific stuff.
        try:
            if not self._enable_offline(pre=False, callback=callback, **kwargs):
                return callback.abort()
        except Exception:
            pass

        return self._cache(callback=callback)

    @check_acls(['disable:offline'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable offline usage")
    def disable_offline(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable offline usage of this token. """
        # Check if token supports offline usage.
        if self.allow_offline is None:
            return callback.error(_("Offline usage not supported by this token."))

        # Check if offline usage is already disabled.
        if not self.allow_offline:
            return callback.error(_("Offline usage already disabled for this token."))

        msg = _("Disable offline usage of token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        # Call child class method to do object specific stuff.
        try:
            if not self._disable_offline(pre=True, callback=callback, **kwargs):
                return callback.abort()
        except Exception:
            pass

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_offline",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        self.allow_offline = False
        self.update_index('allow_offline', self.allow_offline)

        # Call child class method to do object specific stuff.
        try:
            if not self._disable_offline(pre=False, callback=callback, **kwargs):
                return callback.abort()
        except Exception:
            pass

        return self._cache(callback=callback)

    @check_acls(['edit:device_name'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change device name to {device_name}")
    def change_device_name(
        self,
        device_name: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Set the label of the thing this token lives on. """
        msg = _("Change device name of token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_device_name",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        if device_name is None:
            device_name = callback.ask(input_prefill=self.device_name,
                                        message="New device name: ")
        self.device_name = str(device_name)

        return self._cache(callback=callback)

    @check_acls(['edit:offline_expiry'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change offline expiry to {expiry}")
    def change_offline_expiry(
        self,
        expiry: str,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Set offline expiry of this token. """
        # Check if token supports offline usage.
        if self.allow_offline is None:
            return callback.error(_("Offline usage not supported by this token."))

        msg = _("Change offline expiry of token '{token_path}' to '{expiry}'?: ")
        msg = msg.format(token_path=self.rel_path, expiry=expiry)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        # Handle human readable values.
        try:
            expiry = units.time2int(expiry, time_unit="s")
        except Exception as e:
            msg = _("Invalid value for expiry: {error}")
            msg = msg.format(error=e)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_offline_expiry",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # Call child class method to do object specific stuff.
        try:
            if not self._change_offline_expiry(pre=True,
                                                callback=callback,
                                                **kwargs):
                return callback.abort()
        except Exception:
            pass

        self.offline_expiry = expiry

        # Call child class method to do object specific stuff.
        try:
            if not self._change_offline_expiry(pre=False,
                                                callback=callback,
                                                **kwargs):
                return callback.abort()
        except Exception:
            pass

        return self._cache(callback=callback)

    @check_acls(['edit:offline_unused_expiry'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change offline unused expiry to {expiry}")
    def change_offline_unused_expiry(
        self,
        expiry: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Set offline unused expiry of this token. """
        # Check if token supports offline usage.
        if self.allow_offline is None:
            return callback.error(_("Offline usage not supported by this token."))

        msg = _("Change offline unused expiry of token '{token_path}' to '{expiry}'?: ")
        msg = msg.format(token_path=self.rel_path, expiry=expiry)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        # Handle human readable values.
        try:
            expiry = units.time2int(expiry, time_unit="s")
        except Exception as e:
            msg = _("Invalid value for expiry: {error}")
            msg = msg.format(error=e)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_offline_unused_expiry",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # Call child class method to do object specific stuff.
        try:
            if not self._change_offline_unused_expiry(pre=True,
                                                    callback=callback,
                                                    **kwargs):
                return callback.abort()
        except Exception:
            pass

        self.offline_unused_expiry = expiry

        # Call child class method to do object specific stuff.
        try:
            if not self._change_offline_unused_expiry(pre=False,
                                                    callback=callback,
                                                    **kwargs):
                return callback.abort()
        except Exception:
            pass

        return self._cache(callback=callback)

    @check_acls(['enable:session_keep'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable session keep")
    def enable_session_keep(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable keeping of REALM sessions for re-use after beeing offline. """
        # Check if token supports session keeping.
        if self.keep_session == None:
            return callback.error(_("Session keeping not supported by this token."))

        # Check if session keeping is already enabled.
        if self.keep_session:
            return callback.error(_("Session keeping is already enabled for this token."))

        msg = _("Enable session keeping for token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_session_keep",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # Call child class method to do object specific stuff.
        try:
            if not self._enable_session_keep(pre=True,
                                            callback=callback,
                                            **kwargs):
                return callback.abort()
        except Exception:
            pass

        self.keep_session = True
        self.update_index('keep_session', self.keep_session)

        # Call child class method to do object specific stuff.
        try:
            if not self._enable_session_keep(pre=False,
                                            callback=callback,
                                            **kwargs):
                return callback.abort()
        except Exception:
            pass

        return self._cache(callback=callback)

    @check_acls(['disable:session_keep'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable session keep")
    def disable_session_keep(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable session keeping for this token. """
        # Check if token supports session keeping.
        if self.keep_session == None:
            return callback.error(_("Session keeping not supported by this token."))

        # Check if session keeping is already disabled.
        if not self.keep_session:
            return callback.error(_("Session keeping is already disabled for this token."))

        msg = _("Disable session keeping for token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_session_keep",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # Call child class method to do object specific stuff.
        try:
            if not self._disable_session_keep(pre=True,
                                            callback=callback,
                                            **kwargs):
                return callback.abort()
        except Exception:
            pass

        self.keep_session = False
        self.update_index('keep_session', self.keep_session)

        # Call child class method to do object specific stuff.
        try:
            if not self._disable_session_keep(pre=False,
                                            callback=callback,
                                            **kwargs):
                return callback.abort()
        except Exception:
            pass

        return self._cache(callback=callback)

    @check_acls(['enable:auth_script'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable auth script")
    def enable_auth_script(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable token auth script. """
        if not self.auth_script:
            return callback.error(_("No auth script set."))
        # Check if auth_script is already enabled
        if self.auth_script_enabled:
            return callback.error(_("Authorization script already enabled for this token."))

        msg = _("Enable authorization script for token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_auth_script",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.auth_script_enabled = True
        self.update_index('auth_script_enabled', self.auth_script_enabled)
        return self._cache(callback=callback)

    @check_acls(['disable:auth_script'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable auth script")
    def disable_auth_script(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable token auth script. """
        # Check if auth_script is already disabled.
        if not self.auth_script_enabled:
            return callback.error(_("Authorization script already disabled for this token."))

        msg = _("Disable authorization script for token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_auth_script",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.auth_script_enabled = False
        self.update_index('auth_script_enabled', self.auth_script_enabled)
        return self._cache(callback=callback)

    @check_acls(['edit:auth_script'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("change auth script {auth_script}")
    def change_auth_script(
        self,
        auth_script: Union[str,None]=None,
        script_options: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change token auth script. """
        if script_options:
            script_options = script_options.split(" ")

        msg = _("Change authorization script of token '{token_path}' to '{script}'?: ")
        msg = msg.format(token_path=self.rel_path, script=auth_script)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_auth_script",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        return self.change_script(script_var='auth_script',
                        script_options=script_options,
                        script_options_var='auth_script_options',
                        script=auth_script, callback=callback,
                        **kwargs)

    def check_password(
        self,
        password: str,
        force: bool=False,
        callback: JobCallback=default_callback,
        ):
        """ Check password via assiged policy. """
        # Check if token or user has configured a password policy.
        pass_policies = self.get_policies(hook='check_password',
                                        return_type="instance")
        if not pass_policies:
            user = backend.get_object(object_type="user", uuid=self.owner_uuid)
            pass_policies = user.get_policies(hook='check_password',
                                            return_type="instance")
        # Without password policy we do nothing.
        if not pass_policies:
            return True

        if force:
            check_callback = default_callback
        else:
            check_callback = callback

        for x in pass_policies:
            if not x.enabled:
                continue
            if not x.handle_hook(hook_object=self,
                                hook_name="check_password",
                                password=password,
                                callback=check_callback):
                return callback.error()

        return callback.ok()

    def verify_temp_password(
        self,
        password: str,
        password_hash: Union[str,None]=None,
        **kwargs,
        ):
        """ Verify token temp password. """
        if password is None:
            msg = _("Attribute <password> required.")
            raise OTPmeException(msg)
        if self.temp_password_hash is None:
            return
        if self.offline:
            return
        # Create password hash if none was given.
        if not password_hash:
            hash_params = self.temp_password_hash_params
            password_hash = otpme_pass.gen_pass_hash(username=self.owner,
                                                    password=password,
                                                    hash_args=hash_params)['hash']
        # Verify temp password.
        if password_hash != self.temp_password_hash:
            return
        log_msg = _("Token verified by temp password: {token_path}", log=True)[1]
        log_msg = log_msg.format(token_path=self.rel_path)
        logger.info(log_msg)
        config.temp_pass_auth = True
        return True

    def verify_mschap_static(
        self,
        challenge: str,
        response: str,
        temp: bool=False,
        **kwargs,
        ):
        """ Verify MSCHAP challenge/response against static passwords. """
        from otpme.lib import mschap_util
        # Verify second factor token if enabled.
        if self.second_factor_token_enabled:
            log_msg = _("Cannot verify MSCHAP requests if second factor token is enabled.", log=True)[1]
            logger.warning(log_msg)
            return None, False, False

        if not self.mschap_enabled:
            log_msg = _("No MSCHAP authentication enabled for this token.", log=True)[1]
            logger.warning(log_msg)
            return None, False, False

        if temp:
            nt_hash = self.temp_nt_hash
        else:
            nt_hash = self.nt_hash

        if not nt_hash:
            log_msg = _("No NT_HASH set for this token.", log=True)[1]
            logger.debug(log_msg)
            return None, False, False

        # Get NT key from verify_mschap()
        status, \
        nt_key = mschap_util.verify(nt_hash, challenge, response)
        if status:
            if temp:
                log_msg = _("Token verified by temp password: {token_path}", log=True)[1]
                log_msg = log_msg.format(token_path=self.rel_path)
                logger.info(log_msg)
                config.temp_pass_auth = True
            return status, nt_key, nt_hash

        # Default should be None -> Token hash does not match request.
        return None, False, False

        # This point should never be reached.
        msg = _("WARNING: You may have hit a BUG of Token().verify_mschap_static().")
        raise Exception(msg)

    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log(ignore_args=['password'])
    @object_changelog("change password")
    def change_password(
        self,
        password: Union[str,None]=None,
        auto_password: bool=False,
        verify_current_pass: bool=False,
        force: bool=False,
        weak_password: bool=False,
        verify_acls: bool=True,
        temp: bool=False,
        run_policies=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change token password.

        force skips the confirmation like everywhere else. Setting a
        password the password policy rejects is a different decision and
        needs the force_password ACL, so it has its own weak_password.
        """
        # Use destination token if we have one.
        if self.destination_token:
            # Before changing password of the destination token we have to run
            # policies of this token first e.g. to run a AuthOnModify policy.
            if run_policies:
                try:
                    self.run_policies("modify",
                                    callback=callback,
                                    _caller=_caller)
                    self.run_policies("change_password",
                                    callback=callback,
                                    _caller=_caller)
                except Exception as e:
                    return callback.error()

            return self.dst_token.change_password(password=password,
                                            auto_password=auto_password,
                                            force=force,
                                            weak_password=weak_password,
                                            verify_acls=verify_acls,
                                            callback=callback,
                                            **kwargs)
        if self.password_hash is False and not temp:
            msg = _("Token type '{token_type}' does not have a password.")
            msg = msg.format(token_type=self.token_type)
            return callback.error(msg)

        if verify_acls:
            if not self.verify_acl("edit:password"):
                msg = denied_msg(self, "edit:password")
                return callback.error(msg, exception=PermissionDenied)

        # Run policies on password change (e.g. auth_on_action).
        if run_policies and not temp:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_password",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        if auto_password:
            password = self.gen_password()

        if verify_current_pass and self.password_hash:
            current_pass = callback.askpass(_("Current password: "))
            current_hash = self.gen_password_hash(password=current_pass)
            if current_hash != self.password_hash:
                return callback.error(_("Wrong password."))

        password_checked = False
        if not password:
            while True:
                new_password1 = callback.askpass(_("New password: "))
                if new_password1 is None:
                    return callback.abort()

                if isinstance(new_password1, int):
                    new_password1 = str(new_password1)

                if not isinstance(new_password1, str):
                    msg = _("Expected password as <str> but got {password_type}.")
                    msg = msg.format(password_type=type(new_password1))
                    return callback.error(msg)

                if len(new_password1) == 0:
                    msg = _("Received empty password.")
                    return callback.error(msg)

                new_password2 = callback.askpass(_("Re-type password: "))

                if new_password2 is None:
                    return callback.abort()

                if isinstance(new_password2, int):
                    new_password2 = str(new_password2)

                if not isinstance(new_password2, str):
                    msg = _("Expected password as <str> but got {password_type}.")
                    msg = msg.format(password_type=type(new_password2))
                    return callback.error(msg)

                if new_password1 == new_password2:
                    password = new_password1
                    if not self.check_password(password,
                                            force=weak_password,
                                            callback=callback):
                        if not weak_password:
                            return callback.error()
                        if not self.verify_acl("force_password"):
                            msg = denied_msg(self, "force_password")
                            return callback.error(msg)
                        password_checked = True
                    break
                else:
                    return callback.error(_("Sorry, passwords do not match."))

        # Make sure password is a string.
        password = str(password)

        if password == "":
            return callback.error(_("Cannot set empty password."))

        # The check also runs with weak_password set: a password the
        # policy rejects is only allowed with the force_password ACL, and
        # the old code verified that ACL on the interactive path only.
        if not password_checked:
            if not self.check_password(password,
                                    force=weak_password,
                                    callback=callback):
                if not weak_password:
                    return callback.error()
                if not self.verify_acl("force_password"):
                    msg = denied_msg(self, "force_password")
                    return callback.error(msg)

        # Create password hash.
        hash_args = self.get_hash_args()
        x = otpme_pass.gen_pass_hash(username=self.owner,
                                    password=password,
                                    hash_args=[hash_args])
        if temp:
            self.temp_password_hash = x.pop('hash')
            self.temp_password_hash_params = x['hash_args']
        else:
            self.password_hash = x.pop('hash')
            self.password_hash_params = x['hash_args']

        # Create NT hash.
        if self.mschap_enabled:
            if temp:
                self.temp_nt_hash = stuff.gen_nt_hash(password)
            else:
                self.nt_hash = stuff.gen_nt_hash(password)

        if auto_password:
            return_message = _("New password: {password}")
            return_message = return_message.format(password=password)
            callback.send(return_message)

        # Remove sessions with old password.
        if not temp:
            token_sessions = backend.get_sessions(token=self.uuid,
                                                return_type="instance")
            for session in token_sessions:
                if session.access_group == config.realm_access_group:
                    continue
                session.delete(force=True,
                            verify_acls=False)

        return self._cache(callback=callback)

    #@check_acls(['set_temp_password'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log(ignore_args=['temp_password'])
    @object_changelog("set temp password")
    def set_temp_password(
        self,
        temp_password: Union[str,None]=None,
        auto_password: bool=False,
        duration: str="1h",
        force: bool=False,
        weak_password: bool=False,
        verify_acls: bool=True,
        remove: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Set token temp password.

        See change_password(): force skips the confirmation,
        weak_password allows a password the policy rejects.
        """
        if not remove:
            temp_passwords_allowed = self.get_config_parameter('allow_temp_passwords')
            if not temp_passwords_allowed:
                msg = _("Temporary password not allowed.")
                return callback.error(msg)
        if verify_acls:
            if not self.verify_acl("set_temp_password"):
                parent_object = self.get_parent_object()
                if not parent_object.verify_acl("set_temp_password"):
                    msg = denied_msg(self, "set_temp_password",
                            others=[(parent_object, "set_temp_password")])
                    return callback.error(msg, exception=PermissionDenied)

        if remove:
            msg = _("Remove temporary password of token '{token_path}'?: ")
        else:
            msg = _("Set temporary password of token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        # Use destination token if we have one.
        if self.destination_token:
            # Before changing password of the destination token we have to run
            # policies of this token first e.g. to run a AuthOnModify policy.
            if run_policies:
                try:
                    self.run_policies("modify",
                                    callback=callback,
                                    _caller=_caller)
                    self.run_policies("set_temp_password",
                                    callback=callback,
                                    _caller=_caller)
                except Exception as e:
                    return callback.error()

            # We asked for confirmation above, so the destination token
            # must not ask again.
            return self.dst_token.set_temp_password(password=temp_password,
                                            auto_password=auto_password,
                                            remove=remove,
                                            verify_acls=verify_acls,
                                            force=True,
                                            weak_password=weak_password,
                                            callback=callback,
                                            **kwargs)
        # Remove temp password.
        if remove:
            self.set_changelog("removed temp password")
            self.temp_password_expire = 0.0
            self.temp_password_hash = None
            self.temp_password_hash_params = None
            return self._cache(callback=callback)

        # Run policies on password change (e.g. auth_on_action).
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("set_temp_password",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # Set temp password.
        change_result = self.change_password(password=temp_password,
                                            auto_password=auto_password,
                                            verify_acls=False,
                                            force=True,
                                            weak_password=weak_password,
                                            temp=True,
                                            callback=callback)
        if not change_result:
            return change_result

        try:
            duration_seconds = units.time2int(duration, time_unit="s")
        except Exception as e:
            msg = _("Invalid value for relogin timeout: {error}")
            msg = msg.format(error=e)
            return callback.error(msg)

        self.temp_password_expire = time.time() + duration_seconds

        msg, log_msg = _("Token temp password set: {token_path}", log=True)
        msg = msg.format(token_path=self.rel_path)
        log_msg = log_msg.format(token_path=self.rel_path)
        add_info = [f'Duration: {duration}']
        if config.auth_token:
            add_info.append(f'Auth token: {config.auth_token.rel_path}')
        add_info = ", ".join(add_info)
        msg = f"{msg} ({add_info})"
        log_msg = f"{log_msg} ({add_info})"
        logger.info(log_msg)
        callback.send(msg)

        return self._cache(callback=callback)

    def verify_dot1x(self, auth_type: str, **kwargs):
        """ Call default verify method. """
        if auth_type == "mschap":
            return self.verify_dot1x_mschap(**kwargs)
        return self.verify_dot1x_static(**kwargs)

    def verify_dot1x_static(self, password=None, **kwargs):
        if not self.support_dot1x:
            log_msg = _("Token does not support dot1x: {token}", log=True)[1]
            logger.info(log_msg)
            return None
        if not self.dot1x_secret:
            log_msg = _("Token does not have a dot1x secret: {token}", log=True)[1]
            logger.info(log_msg)
            return None
        try:
            sotp_verify_status = sotp.verify(password_hash=self.dot1x_secret,
                                            password=password)
        except Exception as e:
            sotp_verify_status = None
            log_msg = _("Error verifying MSCHAP request (dot1x): {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            logger.warning(log_msg)
        return sotp_verify_status

    def verify_dot1x_mschap(self, challenge=None, response=None, **kwargs):
        if not self.support_dot1x:
            log_msg = _("Token does not support dot1x: {token}", log=True)[1]
            logger.info(log_msg)
            return None, False, False
        if not self.dot1x_secret:
            log_msg = _("Token does not have a dot1x secret: {token}", log=True)[1]
            logger.info(log_msg)
            return None, False, False
        try:
            sotp_verify_status, \
            nt_key, \
            _sotp, \
            _sotp_hash = sotp.verify(password_hash=self.dot1x_secret,
                                    challenge=challenge,
                                    response=response)
        except Exception as e:
            nt_key = None
            _sotp_hash = None
            sotp_verify_status = None
            log_msg = _("Error verifying MSCHAP request (dot1x): {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            logger.warning(log_msg)
        return sotp_verify_status, nt_key, _sotp_hash

    def _get_token_data_attrs(self):
        """ Config attributes that make up this token's transferable
        authentication data. Overridden by token types. Returns None when the
        token type does not support dumping/setting token data. """
        return None

    def _get_token_data(self):
        """ Return this token's authentication data as a dict, or None when the
        token type does not support it. """
        attrs = self._get_token_data_attrs()
        if attrs is None:
            return None
        token_data = {}
        for attr in attrs:
            value = getattr(self, attr, None)
            # Convert incremental list/dict attributes to plain data so the
            # result is JSON serializable.
            copy_method = getattr(value, "copy", None)
            if callable(copy_method):
                try:
                    value = copy_method()
                except Exception:
                    pass
            token_data[attr] = value
        return token_data

    def _set_token_data(self, token_data):
        """ Apply authentication data (dict) to this token. Overridden by token
        types that need custom handling. Returns None when unsupported. """
        attrs = self._get_token_data_attrs()
        if attrs is None:
            return None
        for attr in attrs:
            if attr in token_data:
                setattr(self, attr, token_data[attr])
        return True

    @check_acls(['view:token_data'])
    @object_lock()
    @audit_log()
    def dump_token_data(
        self,
        verify_acls: bool=True,
        run_policies=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Dump the token's authentication data (e.g. to copy it to another
        token of the same type). """
        token_data = self._get_token_data()
        if token_data is None:
            msg = _("Token type '{token_type}' does not support token data.")
            msg = msg.format(token_type=self.token_type)
            return callback.error(msg)

        # Run policies (e.g. auth_on_action).
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("dump_token_data",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        json_data = json.dumps(token_data, sort_keys=True, indent=4)

        return callback.ok(json_data)

    @check_acls(['edit:token_data'])
    @object_lock()
    @audit_log()
    @object_changelog("set token data")
    def set_token_data(
        self,
        token_data: str,
        force: bool=False,
        verify_acls: bool=True,
        run_policies=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Set the token's authentication data (e.g. copied from another token
        of the same type via dump_token_data). """
        if self._get_token_data_attrs() is None:
            msg = _("Token type '{token_type}' does not support token data.")
            msg = msg.format(token_type=self.token_type)
            return callback.error(msg)

        msg = _("Set token data of token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        # Run policies (e.g. auth_on_action).
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("set_token_data",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        try:
            data = json.loads(token_data)
        except Exception:
            msg = _("Invalid json token data.")
            return callback.error(msg)

        if self._set_token_data(data) is None:
            msg = _("Token type '{token_type}' does not support token data.")
            msg = msg.format(token_type=self.token_type)
            return callback.error(msg)

        return self._cache(callback=callback)

    def set_pin_hash(self, pin: str):
        """ Keep a PIN as hash with a salt of its own, made like a
        password hash (default_pw_hash_type, Argon2_i by default).

        For tokens whose PIN the server checks without needing it in
        the clear: TOTP/HOTP in mode2, where whoever has server_secret
        (an offline token on a host carries it) could otherwise log in
        with any PIN, and tiqr, whose PIN is asked after the phone
        answered. The hash stays on the nodes: a host never gets it
        (sync fields, offline config), as a hash of a short PIN is
        found by trying them all. The token class declares PIN_HASH and
        PIN_HASH_PARAMS in its object config.
        """
        hash_args = self.get_hash_args()
        result = otpme_pass.gen_pass_hash(username=self.owner,
                                        password=pin,
                                        hash_args=[hash_args])
        self.pin_hash = result['hash']
        self.pin_hash_params = result['hash_args']

    def clear_pin_hash(self):
        self.pin_hash = None
        self.pin_hash_params = None

    def verify_pin_hash(self, pin: Union[str,None]):
        """ Check a PIN against the hash. A token without one is
        refused: its PIN can no longer be checked, set a new one with
        change_pin. """
        import hmac
        if not getattr(self, "pin_hash", None) \
        or not getattr(self, "pin_hash_params", None):
            log_msg = _("Token has no PIN hash, set a new PIN: {rel_path}", log=True)[1]
            log_msg = log_msg.format(rel_path=self.rel_path)
            logger.warning(log_msg)
            return False
        if not pin:
            return False
        result = otpme_pass.gen_pass_hash(username=self.owner,
                                        password=pin,
                                        hash_args=self.pin_hash_params)
        return hmac.compare_digest(result['hash'], self.pin_hash)

    def check_pin(
        self,
        pin: str,
        callback: JobCallback=default_callback,
        ):
        """ Check PIN via assiged policy. """
        # Check if token or user has configured a PIN policy.
        pin_policies = self.get_policies(hook='check_pin',
                                        return_type="instance")
        if not pin_policies:
            user = backend.get_object(object_type="user", uuid=self.owner_uuid)
            pin_policies = user.get_policies(hook='check_pin',
                                            return_type="instance")
        # Without PIN policy we do nothing.
        if not pin_policies:
            return True

        for x in pin_policies:
            if not x.handle_hook(hook_object=self,
                                hook_name="check_pin",
                                pin=pin,
                                callback=callback):
                return callback.error()

        return callback.ok()

    @check_acls(['edit:pin'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log(ignore_args=['pin'])
    @object_changelog("change PIN")
    def change_pin(
        self,
        pin: Union[str,None]=None,
        auto_pin: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change token PIN. """
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_pin",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # Call child class method that may return a new PIN or just do some
        # other checks. If the method returns a int its used as the new PIN.
        # If the method returns False we abort PIN changing else we continue as
        # usual.
        x = self._change_pin(pin=pin, pre=True, callback=callback, **kwargs)
        if not isinstance(x, bool):
            pin = x
        if x is False:
            return callback.abort()

        if not pin and not auto_pin:
            answer = False
            while not answer:
                answer = callback.ask(_("Use auto-generated PIN?: "))
            if answer.lower() == "y":
                auto_pin = True

        if auto_pin:
            pin = stuff.gen_pin(self.default_pin_len)

        if not pin:
            while True:
                new_pin1 = callback.askpass(_("New PIN: "))
                if not self.check_pin(new_pin1, callback=callback):
                    return callback.error()

                new_pin2 = callback.askpass(_("Re-type PIN: "))
                if new_pin1 == new_pin2:
                    pin = new_pin1
                    break
                else:
                    return callback.error(_("Sorry, PINs do not match."))

        if not self.check_pin(pin, callback=callback):
            return callback.error()

        if auto_pin:
            return_message = _("New PIN: {pin}")
            return_message = return_message.format(pin=pin)
        else:
            return_message = None

        # Run child class method (e.g. handle token specific stuff when
        # changing the PIN).
        if not self._change_pin(pin=pin, callback=callback, **kwargs):
            return callback.abort()

        # Set new PIN.
        self.pin = pin

        # Remove sessions with old PIN.
        token_sessions = backend.get_sessions(token=self.uuid,
                                            return_type="instance")
        for session in token_sessions:
            if session.access_group == config.realm_access_group:
                continue
            session.delete(force=True, verify_acls=False)

        if return_message:
            callback.send(return_message)

        return self._cache(callback=callback)

    def get_otp(
        self,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Gen OTP and return it as string. """
        if self.destination_token:
            verify_token = self.dst_token
            if not verify_token:
                return callback.error(_("Unable to get destination token."))
        else:
            verify_token = self
        if verify_token.pass_type != "otp":
            return callback.error(_("This is not a OTP token."))

        if run_policies:
            try:
                self.run_policies("get_otp",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        otp = verify_token.gen_otp(callback=callback, **kwargs)[0]
        return callback.ok(otp)

    def change_mode(self, callback: JobCallback=default_callback, **kwargs):
        """ This method must be overridden by the token child class """
        return callback.error(_("Token does not have different operation modes."))

    def get_modes(
        self,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Get valid token OTP modes """
        try:
            modes = self.valid_modes
        except Exception:
            modes = []
        if _caller == "CLIENT":
            modes = "\n".join(modes)
        return callback.ok(modes)

    def resync(self, callback: JobCallback=default_callback, **kwargs):
        """ Dummy method. """
        return callback.error(_("Invalid command for this token: resync"))

    @object_lock()
    def inherit_acls(self, callback: JobCallback=default_callback, **kwargs):
        """ Wrapper method to inherit ACLs from token owner instead of unit. """
        # Our parent object is the token owner which may already be locked
        # if this is a token add/del. So we have to acquire no lock.
        user = backend.get_object(object_type="user", uuid=self.owner_uuid)
        if not user:
            msg, log_msg = _("Unable to find user with UUID: {owner_uuid}", log=True)
            msg = msg.format(owner_uuid=self.owner_uuid)
            log_msg = log_msg.format(owner_uuid=self.owner_uuid)
            logger.critical(log_msg)
            return callback.error(msg)

        return super().inherit_acls(parent_object=user,
                                        callback=callback, **kwargs)

    def pre_deploy(
        self,
        _caller: str="API",
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """
        Deploy token. This method could be overridden by the token child class
        """
        return callback.ok()

    def deploy(
        self,
        _caller: str="API",
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """
        Deploy token. This method should be overridden by the token child class
        """
        return callback.error(_("This token does not support deploying."))

    @object_lock(full_lock=True)
    @load_object(force=False)
    @backend.transaction
    @run_pre_post_add_policies()
    @audit_log(ignore_args=['password'])
    @object_changelog("add")
    def add(
        self,
        owner_uuid: str,
        verbose_level: int=0,
        write: bool=True,
        run_policies: bool=True,
        force: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Add token. """
        # Set owner before running _prepare_add() to ensure parent object can
        # be determined.
        self.owner_uuid = owner_uuid
        # Update index.
        self.add_index('token_type', self.token_type)
        self.add_index('pass_type', self.pass_type)
        self.add_index('owner_uuid', self.owner_uuid)
        self.add_index('support_dot1x', self.support_dot1x)
        self.add_index('support_links', self.support_links)
        ## Tokens should not inherit ACLs by default.
        #self.acl_inheritance_enabled = False

        # Run parent class stuff e.g. verify ACLs.
        check_exists = True
        if force:
            check_exists = False
        prepare_add_kwargs = kwargs.copy()
        prepare_add_kwargs.pop("verify_acls")
        result = self._prepare_add(verify_acls=False,
                                    check_exists=check_exists,
                                    run_policies=run_policies,
                                    callback=callback,
                                    **prepare_add_kwargs)
        if result is False:
            return callback.error()

        # Inherit ACLs before _add(): it asks them, whether the secret
        # and the PIN of the new token may be shown (view_all:secret).
        # Not by moving super().add() up: it writes the object, and
        # _add() sets what a write wants, the password and the push
        # script of an otp_push token.
        try:
            inherit_status = self.inherit_acls(force=True,
                                            verify_acls=False,
                                            verbose_level=verbose_level,
                                            callback=callback)
            inherit_error = ""
        except Exception as e:
            config.raise_exception()
            inherit_status = False
            inherit_error = _("WARNING: Unable to inherit ACLs from parent object: {e}")
            inherit_error = inherit_error.format(e=e)
        if not inherit_status:
            return callback.error(inherit_error)

        # Call child class method (to do token specific stuff).
        token_add_status = self._add(owner_uuid=owner_uuid,
                                    force=force,
                                    _caller=_caller,
                                    callback=callback,
                                    verbose_level=verbose_level,
                                    **kwargs)
        if not token_add_status:
            return token_add_status

        # Add object using parent class.
        add_status = super().add(verbose_level=verbose_level,
                                            force=force,
                                            write=write,
                                            inherit_acls=False,
                                            callback=callback,
                                            **kwargs)
        if not add_status:
            return add_status

        # Token add status may be the generated passsword of the new token.
        return token_add_status

    def is_default_token(self, callback: JobCallback=default_callback):
        """ Check if token is users default token. """
        token_owner = backend.get_object(object_type="user",
                                        uuid=self.owner_uuid)
        if not token_owner:
            return False
        if self.uuid == token_owner.default_token:
            return True
        return False

    def is_special_object(self, return_true_false: bool=True):
        """ Check if object is a base or internal object. """
        base_object, \
        internal_object = cli.check_special_object("user", self.owner)
        if not return_true_false:
            return base_object, internal_object
        if base_object:
            return True
        if internal_object:
            return True
        return False

    def _shares_data_for_notify(self, persist_mount: bool=True,
        skip_disabled: bool=False, skip_no_mount: bool=False):
        """ Build the per-share notify dict for every share this token
        reaches (directly or via roles). Returns {} if the token isn't
        wired to any share.

        skip_disabled: leave out disabled shares. Set it for mount
        notifications only. An unmount has to reach them, a share may
        have been disabled while still mounted on the agent, and a
        missed share.disable notification would leave a stale mount
        behind.

        skip_no_mount: leave out the shares this token does not get
        mounted by itself (see Share.add_no_mount_token()). Set it for
        mount notifications only: an unmount has to reach them too,
        they may have been mounted by hand. """
        token_shares = self.get_shares(skip_disabled=skip_disabled,
                                       return_type="instance")
        shares_data = {}
        for share in token_shares:
            if skip_no_mount:
                if share.is_no_mount_token(self.uuid):
                    continue
            share_nodes = share.get_nodes(include_pools=True,
                                          return_type="instance")
            # No enabled node, nothing to mount from. An unmount is
            # sent anyway; skip_no_mount is set for a mount only.
            if not share_nodes and skip_no_mount:
                continue
            node_fqdns = [node.fqdn for node in share_nodes]
            share_hosts = []
            if share.limit_by_hosts:
                share_hosts = share.get_hosts(include_groups=True,
                                              include_roles=True,
                                              return_type="uuid")
            share_id = share.share_id
            shares_data[share_id] = {
                'name': share.name,
                'realm': share.realm,
                'site': share.site,
                'nodes': node_fqdns,
                'limit_hosts': share.limit_by_hosts,
                'hosts': share_hosts,
                'encrypted': share.encrypted,
                'sotp_signing': share.sotp_signing,
                'mount_timeout': share.mount_timeout,
                'tokens': [self.rel_path],
                'persist': persist_mount,
            }
        return shares_data

    @check_acls(['enable:object'])
    @object_lock()
    def enable(
        self,
        *args,
        persist_mount: Union[bool,None]=None,
        share_notifications: Union[bool,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Send share_mount notifications on enable.

        Once the token is enabled again, share.get_tokens
        (skip_disabled=True) starts returning it, so any share it can
        reach should be (re)mounted by the agent. Over-notification
        for shares the user already had via other tokens is harmless
        -- the agent's mount handler is idempotent. """
        if not self.owner or self.owner == ADMIN_USER:
            return super().enable(*args, callback=callback, **kwargs)
        result = super().enable(*args, callback=callback, **kwargs)
        if not result:
            return result
        if persist_mount is None:
            persist_mount = True
        shares_data = self._shares_data_for_notify(persist_mount=persist_mount,
                                                    skip_disabled=True,
                                                    skip_no_mount=True)
        if shares_data:
            owner = self.owner
            def post_method():
                notify(username=owner,
                       event_type="share_mount",
                       data=shares_data)
            if share_notifications is None:
                share_notifications = self.get_share_notifications()
            if share_notifications:
                callback.post_methods.append(post_method)
        return result

    @check_acls(['disable:object'])
    @object_lock()
    def disable(
        self,
        *args,
        persist_mount: Union[bool,None]=None,
        share_notifications: Union[bool,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Send share_unmount notifications on disable.

        The token is going away from share.get_tokens
        (skip_disabled=True). Tell the owner's agent that this
        specific token no longer grants access -- the agent decides
        whether to unmount (no other token reaches the share) or
        keep the mount (the user still has access via a different
        token). Snapshot BEFORE super().disable so we still see the
        reachable shares even if the disable cascade strips them. """
        if not self.owner or self.owner == ADMIN_USER:
            return super().disable(*args, callback=callback, **kwargs)
        if persist_mount is None:
            persist_mount = True
        shares_data = self._shares_data_for_notify(persist_mount=persist_mount)
        result = super().disable(*args, callback=callback, **kwargs)
        if not result:
            return result
        if shares_data:
            owner = self.owner
            def post_method():
                notify(username=owner,
                       event_type="share_unmount",
                       data=shares_data)
            if share_notifications is None:
                share_notifications = self.get_share_notifications()
            if share_notifications:
                callback.post_methods.append(post_method)
        return result

    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("rename from {self.name} to {new_name}")
    def rename(
        self,
        new_name: str,
        force: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Rename a token. """
        if self.is_default_token(callback=callback):
            allow_rename = self.get_config_parameter('allow_default_token_rename')
            if not allow_rename:
                msg = _("Default token rename is not allowed.")
                return callback.error(msg)

        msg = _("Rename token '{token_path}' to '{new_name}'?: ")
        msg = msg.format(token_path=self.rel_path, new_name=new_name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        # Build new OID.
        new_oid = oid.get(object_type=self.type,
                            realm=self.realm,
                            site=self.site,
                            user=self.owner,
                            name=new_name)

        return self._rename(new_oid, callback=callback, _caller=_caller, **kwargs)

    # The move ACL of the token, as every other object type asks it in
    # OTPmeObject.move(). This one asked nothing on the side of the token:
    # only add:token of the new user, so a token of somebody else could
    # be taken over by anybody who may add tokens to themselves.
    @check_acls(acls=['move'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("move to {new_token_path}")
    def move(
        self,
        new_token_path: str,
        force: bool=False,
        replace: bool=False,
        keep_acls: bool=False,
        run_policies: bool=True,
        verify_acls: bool=True,
        verbose_level: int=0,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Move a token from one user to another. """
        try:
            new_owner_name = new_token_path.split("/")[0]
            new_token_name = new_token_path.split("/")[1]
        except Exception:
            new_owner_name = new_token_path
            new_token_name = None

        owner = backend.get_object(object_type="user", uuid=self.owner_uuid)
        if not owner:
            msg = _("Uuuh, token owner does not exist: {owner_uuid}")
            msg = msg.format(owner_uuid=self.owner_uuid)
            return callback.error(msg)

        new_owner = backend.get_object(object_type="user",
                                        name=new_owner_name,
                                        realm=config.realm)
        if not new_owner:
            msg = _("Unknown user: {user_name}")
            msg = msg.format(user_name=new_owner_name)
            return callback.error(msg)

        if new_owner.site != config.site:
            msg = _("Cross site token moves are not supported yet.")
            return callback.error(msg)

        # Try to determine new token name when moving from/to TOKENSTORE.
        send_moved_message = False
        if new_owner.name == config.token_store_user:
            if new_token_name is not None:
                msg = _("Token name will be generated automatically when moving a token to the {token_store_user}.")
                msg = msg.format(token_store_user=config.token_store_user)
                return callback.error(msg)
            send_moved_message = True
            counter = 0
            # Find free token name.
            while True:
                counter_str = ""
                if counter > 0:
                    counter_str = str(counter)
                new_token_name = f"{owner.name}:{self.name}{counter_str}"
                token_path = f"{new_owner.name}/{new_token_name}"
                result = backend.search(object_type="token",
                                        attribute="rel_path",
                                        value=token_path,
                                        return_type="uuid")
                if not result:
                    break
                counter += 1

        elif owner.name == config.token_store_user:
            if new_token_name is None:
                try:
                    new_token_name = self.name.split(":")[1]
                    send_moved_message = True
                except Exception:
                    pass

        if new_token_name is None:
            msg = _("Need token name.")
            return callback.error(msg)

        old_token_uuid = False
        is_default_token = False
        x_token = backend.get_object(object_type="token",
                                    realm=self.realm,
                                    site=self.site,
                                    name=new_token_name,
                                    user=new_owner_name)
        if x_token:
            if new_owner.default_token == x_token.uuid:
                is_default_token = True
            if not replace:
                if is_default_token:
                    msg = _("Override default token: {token_path}?: ")
                    msg = msg.format(token_path=x_token.rel_path)
                else:
                    msg = _("Override existing token: {token_path}?: ")
                    msg = msg.format(token_path=x_token.rel_path)
                if not self.ask_change_confirmation(msg, force=force, callback=callback):
                    return callback.abort()
            old_token_uuid = x_token.uuid
            # Used OTPs and counters are keyed by token UUID, and on
            # replace the moved token takes this one over -- so without
            # this they would carry on as the new token's. A fresh HOTP
            # token moved onto an old one would inherit its counter and
            # reject every OTP until the app caught up. User.add_token()
            # does the same before its own replace.
            x_token.delete_used_data_objects()
            # Delete object from backend instead of calling del_token()
            # to preserve token roles etc.
            del_status = backend.delete_object(x_token.oid, cluster=True)
            if not del_status:
                return del_status

        # Remove token from old owner. The move ACL above decides that, and
        # the move ran its policies already: the del_token ones would ask
        # for a reauth a second time.
        try:
            del_result = owner.del_token(token_name=self.name,
                                        force=True,
                                        keep_token=True,
                                        remove_default_token=True,
                                        verify_acls=False,
                                        run_policies=False,
                                        _caller=_caller,
                                        callback=callback)
        except Exception as e:
            msg = _("Failed to remove token from user: {owner}: {error}")
            msg = msg.format(owner=self.owner, error=e)
            return callback.error(msg)
        if not del_result:
            return callback.error()

        # Reload token config e.g. to get new ACLs after calling del_token().
        self._load()

        # Whether the token gives up the default ACLs of its old user
        # and takes those of the new one, as an object that changes its
        # unit does.
        #
        # Not asked when the token stays with its user and only gets a
        # new name: there are no other default ACLs to take. The check
        # in get_move_acl_inheritance() is about handing a token the
        # default ACLs of somebody else, and it refuses anyone not
        # logged in -- the SSO recovery renaming its staging token
        # logged a denial for nothing.
        if new_owner.uuid == owner.uuid:
            inherit_acls = False
            inherit_acls_message = None
        else:
            inherit_acls, \
            inherit_acls_message = self.get_move_acl_inheritance(keep_acls)

        # What the token ACLs policy of the old user gave the token for
        # being its token goes, whatever the inheritance says: it is not
        # a default ACL, it is ownership, and kept it would leave the old
        # user and their default token a hold on a token of somebody else.
        if not self.handle_owner_policy_acls("delete", owner,
                                            callback=callback):
            return callback.error()

        if inherit_acls:
            callback.send(_("* Removing default ACLs of old user..."))
            # From the owner it still has, see inherit_acls() above.
            if not self.inherit_acls(remove=True,
                                    force=True,
                                    verbose_level=verbose_level,
                                    callback=callback):
                return callback.error()
        elif inherit_acls_message:
            msg = _("* NOT applying/removing default ACLs of new/old user: {inherit_acls_message}")
            msg = msg.format(inherit_acls_message=inherit_acls_message)
            callback.send(msg)

        # FIXME: A token move is mostly a move in the backend. This will change
        #        when we support cross site moves.
        # Build new OID.
        new_oid = oid.get(object_type=self.type,
                        realm=self.realm,
                        site=self.site,
                        user=new_owner.name,
                        name=new_token_name)
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("move",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        # Set new name.
        self.name = new_oid.name
        # Set new owner.
        self.owner = new_owner.name
        self.owner_uuid = new_owner.uuid
        # Update index.
        self.update_index('owner_uuid', self.owner_uuid)
        # Set new object ID.
        old_oid = self.oid
        self.set_oid(new_oid=new_oid, switch_lock=True, lock_caller="move")
        # Set new paths.
        self.set_path()

        if inherit_acls:
            callback.send(_("* Applying default ACLs of new user..."))
            # From the new owner now, see inherit_acls() above.
            if not self.inherit_acls(force=True,
                                    verbose_level=verbose_level,
                                    callback=callback):
                return callback.error()

        # And what the token ACLs policy of the new user gives, see above.
        if not self.handle_owner_policy_acls("add", new_owner,
                                            callback=callback):
            return callback.error()

        # Update object config.
        self.update_object_config()

        # Delete old token.
        backend.delete_object(old_oid, cluster=True)

        # Set token UUID of replaced token.
        if replace:
            if old_token_uuid:
                self.uuid = old_token_uuid

        # Write token before adding it to new owner.
        self._write(callback=callback)

        # Add token to new owner.
        try:
            # Never replace=True: the replace is done above -- the token
            # it replaces is gone, and this one has its UUID. Asked to
            # replace, add_token() found this very token under the name,
            # put it into the trash, deleted it and returned before
            # adding it to the user: a token moved onto a name nobody
            # had was then missing from user.tokens.
            new_owner.add_token(token_name=new_token_name,
                            new_token=self,
                            replace=False,
                            force=True,
                            verify_acls=verify_acls,
                            _caller=_caller,
                            callback=callback)
        except Exception as e:
            msg = _("Failed to add token to user: {owner_name}: {error}")
            msg = msg.format(owner_name=new_owner.name, error=e)
            return callback.error(msg)

        if send_moved_message:
            msg = _("Moved token to: {owner_name}/{token_name}")
            msg = msg.format(owner_name=new_owner.name, token_name=new_token_name)
            callback.send(msg)

        return self._write(callback=callback)

    def handle_owner_policy_acls(self, action, user, callback=default_callback):
        """ Take back ("delete") or give ("add") what the token ACLs
        policies of <user> give a token of it, see
        TokenaclsPolicy.handle_owner_change(). """
        policies = user.get_policies(policy_type="tokenacls",
                                    return_type="instance")
        for policy in policies:
            if not policy.handle_owner_change(action,
                                            user=user,
                                            token=self,
                                            callback=callback):
                return False
        return True

    def _del_token_counter(self):
        """ Forget every counter this token has.

        A counter only says something as long as the same thing keeps
        counting. A token that replaces another one takes its UUID
        over, and a fido2 token that is deployed again gets a new
        credential with a counter of its own -- in both cases what the
        old one counted is not an answer about the new one, and it is
        above it: a replaced fido2 token was refused with

            Already used token counter: 4 vs. 164

        for every assertion it made, because the authenticator that was
        replaced had got to 164.
        """
        for token_counter in self._get_token_counter():
            token_counter.delete()

    def delete_used_data_objects(self):
        """ Delete 'used' objects (e.g. token counter).

        The counter is asked for whatever the token is, and not only
        for an OTP token: a fido2 or passkey token keeps one as well,
        from the signature counter of its authenticator, and that one
        belongs to the credential this token had. Used OTPs are an OTP
        thing and stay with the OTP tokens.
        """
        if self.pass_type == "otp":
            # Used OTPs must be deleted for counter based tokens too.
            used_otps = self._get_used_otps()
            for used_otp in used_otps:
                used_otp.delete()
        self._del_token_counter()

    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("delete")
    def delete(
        self,
        force: bool=False,
        remove_default_token: bool=False,
        add_to_trash: bool=True,
        deleted_by: Union[str,None]=None,
        verify_acls: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Delete token. """
        exception = []

        # The admin token is the superuser of the site, like the admin
        # user it belongs to (see User.delete()). This used to ask
        # whether the UUID of the site was the one of the token as
        # well, which it never is, so nothing kept it from being deleted.
        if self.is_superuser():
            return callback.error(_("Cannot delete the admin token of the site."))

        # Get parent object to check ACLs.
        if verify_acls:
            parent_object = self.get_parent_object()
            if not self.verify_acl("delete:object"):
                del_acl = f"delete:{self.type}"
                if not parent_object.verify_acl(del_acl):
                    msg = denied_msg(self, "delete:object",
                                    others=[(parent_object, del_acl)])
                    return callback.error(msg, exception=PermissionDenied)

        check_default_token = False
        if not remove_default_token:
            if self.is_default_token(callback=callback):
                check_default_token = True

        if check_default_token:
            allow_delete = self.get_config_parameter('allow_default_token_deletion')
            if not allow_delete:
                msg = _("Default token deletion is not allowed.")
                return callback.error(msg)

        # Get roles to remove token from.
        token_roles = self.get_roles(return_type="instance", recursive=False)
        _token_roles = []
        for x in token_roles:
            if x.site != config.site:
                continue
            _token_roles.append(x.name)

        # Get groups to remove token from.
        token_groups = self.get_groups(include_roles=False,
                                    return_type="instance")
        _token_groups = []
        for x in token_groups:
            if x.site != config.site:
                continue
            _token_groups.append(x.name)

        # Get accessgroups to remove token from.
        token_accessgroups = self.get_access_groups(include_roles=False,
                                                    return_type="instance")
        _token_accessgroups = []
        for x in token_accessgroups:
            if x.site != config.site:
                continue
            _token_accessgroups.append(x.name)

        if token_roles:
             msg = _("Token '{token_name}' is in the following roles: {roles}")
             msg = msg.format(token_name=self.name, roles=', '.join(_token_roles))
             exception.append(msg)

        if token_groups:
             msg = _("Token '{token_name}' is in the following groups: {groups}")
             msg = msg.format(token_name=self.name, groups=', '.join(_token_groups))
             exception.append(msg)

        if token_accessgroups:
             msg = _("Token '{token_name}' is in the following access groups: {access_groups}")
             msg = msg.format(token_name=self.name, access_groups=', '.join(_token_accessgroups))
             exception.append(msg)

        exception_str = chr(10).join(exception) if exception else None
        if not self.ask_delete_confirmation(force=force, exception=exception_str, callback=callback):
            return callback.abort()

        # Not without the copy, see OTPmeObject.delete().
        if add_to_trash:
            if self.add_to_trash(deleted_by=deleted_by,
                                callback=callback) is False:
                return callback.error()

        # Our parent object is the token owner which may already be locked
        # if this is a token add/del. So we have to acquire no lock.
        user = backend.get_object(object_type="user", uuid=self.owner_uuid)
        # Delete sessions of this token.
        if user:
            session_list = backend.get_sessions(user=user.uuid,
                                            return_type="instance")
            for session in session_list:
                if session.auth_token != self.uuid:
                    continue
                session.delete(force=True,
                            recursive=True,
                            verify_acls=False)

        # Delete used OTPs and counters of this token.
        self.delete_used_data_objects()

        # Remove token from found objects.
        member_objects = token_roles + token_groups + token_accessgroups
        for x in member_objects:
            if x.site != config.site:
                continue
            # Only this token is going. The ones an SSO portal manages
            # next to it keep their memberships.
            x.remove_token(self.uuid,
                            force=True,
                            verify_acls=False,
                            skip_portal_token=True,
                            callback=callback)

        # Delete object using parent class.
        return super().delete(verbose_level=verbose_level,
                                add_to_trash=False,
                                force=force,
                                callback=callback)

    def show_config(
        self,
        config_lines: Union[List,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Show token config. """
        if config_lines is None:
            config_lines = []
        lines = []

        lines.append(f'TOKEN_PATH="{self.rel_path}"')

        if self.verify_acl("view:token_type"):
            lines.append(f'TOKEN_TYPE="{self.token_type}"')
        else:
            lines.append('TOKEN_TYPE=""')

        lines.append(f'OWNER="{self.owner}"')

        if self.verify_acl("view:device_name"):
            lines.append(f'DEVICE_NAME="{self.device_name}"')
        else:
            lines.append('DEVICE_NAME=""')

        if self.verify_acl("view:pass_type"):
            lines.append(f'PASS_TYPE="{self.pass_type}"')
        else:
            lines.append('PASS_TYPE=""')

        if self.verify_acl("view:accessgroups"):
            access_groups = ",".join(self.get_access_groups(include_roles=False))
            lines.append(f'ACCESS_GROUPS="{access_groups}"')
        else:
            lines.append('ACCESS_GROUPS=""')

        if self.verify_acl("view:groups"):
            groups = ",".join(self.get_groups(include_roles=False))
            lines.append(f'GROUPS="{groups}"')
        else:
            lines.append('GROUPS=""')

        if self.pin:
            if self.verify_acl("view_all:pin"):
                lines.append(f'PIN="{self.pin}"')
            else:
                lines.append('PIN=""')

            if self.verify_acl("view:pin_status"):
                lines.append(f'PIN_ENABLED="{self.pin_enabled}"')
            else:
                lines.append('PIN_ENABLED=""')

        if self.password_hash:
            if self.verify_acl("view_all:password"):
                lines.append(f'PASSWORD_HASH="{self.password_hash}"')
            else:
                lines.append('PASSWORD_HASH=""')

        if self.temp_password_hash:
            if self.verify_acl("view_all:password"):
                lines.append(f'TEMP_PASSWORD_HASH="{self.temp_password_hash}"')
            else:
                lines.append('TEMP_PASSWORD_HASH=""')

        if self.temp_password_expire:
            if self.verify_acl("view:temp_password_expire"):
                temp_password_expire = datetime.datetime.fromtimestamp(self.temp_password_expire)
                lines.append(f'TEMP_PASSWORD_EXPIRY="{temp_password_expire}"')
            else:
                lines.append('TEMP_PASSWORD_EXPIRY=""')

        if isinstance(self.mschap_enabled, bool):
            if self.verify_acl("view:mschap") \
                or self.verify_acl("enable:mschap") \
                or self.verify_acl("disable:mschap"):
                lines.append(f'MSCHAP_ENABLED="{self.mschap_enabled}"')
            else:
                lines.append('MSCHAP_ENABLED=""')

        # A type without MSCHAP has no NT hash.
        if self.mschap_enabled is not None and self.nt_hash:
            if self.verify_acl("view_all:nt_hash"):
                lines.append(f'NT_HASH="{self.nt_hash}"')
            else:
                lines.append('NT_HASH=""')

        # FIXME: Currently we output secret in OTPmeObject()
        #        but this may change in the future.
        #if self.secret:
        #    if self.verify_acl("view_all:secret"):
        #        lines.append(f'SECRET="{self.secret}"')
        #    else:
        #        lines.append('SECRET=""')

        auth_script = ""
        auth_script_options = ""
        # Which script a token has is no secret: "view" shows it.
        if self.verify_acl("view:auth_script") \
        or self.verify_acl("edit:auth_script"):
            if self.auth_script:
                x = backend.get_object(object_type="script", uuid=self.auth_script)
                if x:
                    auth_script = x.rel_path
            if self.auth_script_options:
                auth_script_options = " ".join(self.auth_script_options)

        lines.append(f'AUTH_SCRIPT="{auth_script}"')
        lines.append(f'AUTH_SCRIPT_OPTIONS="{auth_script_options}"')

        if self.auth_script_enabled is not None:
            if self.verify_acl("view:auth_script") \
                or self.verify_acl("enable:auth_script") \
                or self.verify_acl("disable:auth_script"):
                lines.append(f'AUTH_SCRIPT_ENABLED="{self.auth_script_enabled}"')
            else:
                lines.append('AUTH_SCRIPT_ENABLED=""')

        if isinstance(self.allow_offline, bool):
            if self.verify_acl("view:offline_status") \
                or self.verify_acl("enable:offline") \
                or self.verify_acl("disable:offline"):
                lines.append(f'ALLOW_OFFLINE="{self.allow_offline}"')
            else:
                lines.append('ALLOW_OFFLINE=""')

        if isinstance(self.offline_expiry, int):
            if self.verify_acl("view:offline_expiry") \
                or self.verify_acl("edit:offline_expiry"):
                lines.append(f'OFFLINE_EXPIRY="{self.offline_expiry}"')
            else:
                lines.append('OFFLINE_EXPIRY=""')

        if isinstance(self.offline_unused_expiry, int):
            if self.verify_acl("view:offline_unused_expiry") \
                or self.verify_acl("edit:offline_unused_expiry"):
                lines.append(f'OFFLINE_UNUSED_EXPIRY="{self.offline_unused_expiry}"')
            else:
                lines.append('OFFLINE_UNUSED_EXPIRY=""')

        if isinstance(self.keep_session, bool):
            if self.verify_acl("view:session_keep") \
                or self.verify_acl("enable:session_keep") \
                or self.verify_acl("disable:session_keep"):
                lines.append(f'KEEP_SESSION="{self.keep_session}"')
            else:
                lines.append('KEEP_SESSION=""')

        if self.used_otp_salt is not None:
            if self.verify_acl("view_all:used_otp_salt") \
            or self.verify_acl("edit:used_otp_salt"):
                used_otp_salt = self.used_otp_salt
            else:
                used_otp_salt = ""
            lines.append(f'USED_OTP_SALT="{used_otp_salt}"')

        if self.mode is not None:
            if self.verify_acl("view:mode") or self.verify_acl("edit:mode"):
                lines.append(f'MODE="{self.mode}"')
            else:
                lines.append('MODE=""')

        if self.sso_deploy is not None:
            if self.verify_acl("view:sso_deploy") \
                or self.verify_acl("enable:sso_deploy") \
                or self.verify_acl("disable:sso_deploy"):
                lines.append(f'SSO_DEPLOY="{self.sso_deploy}"')
            else:
                lines.append('SSO_DEPLOY=""')

        if self.verify_acl("view:portal_mgmt") \
            or self.verify_acl("enable:portal_mgmt") \
            or self.verify_acl("disable:portal_mgmt"):
            lines.append(f'PORTAL_MGMT="{self.portal_mgmt}"')
        else:
            lines.append('PORTAL_MGMT=""')

        # Append lines from child class.
        lines += config_lines

        return super().show_config(config_lines=lines,
                                    callback=callback,
                                    **kwargs)

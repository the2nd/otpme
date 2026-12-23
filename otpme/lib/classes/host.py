# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
from typing import Union

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {__name__}")
        msg = msg.format(__name__=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import oid
from otpme.lib import cli
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import otpme_acl
from otpme.lib.audit import audit_log
from otpme.lib.changelog import object_changelog
from otpme.lib.locking import object_lock
from otpme.lib.otpme_acl import check_acls
from otpme.lib.otpme_acl import denied_msg
from otpme.lib.job.callback import JobCallback
from otpme.lib.register import register_module
from otpme.lib.typing import match_class_typing
from otpme.lib.classes.device import OTPmeDevice
from otpme.lib.classes.otpme_host import OTPmeHost
from otpme.lib.classes.otpme_object import name_len_setter
from otpme.lib.protocols.utils import register_commands
from otpme.lib.host_cert_renew import HOST_CERT_RENEW

from otpme.lib.classes.otpme_host import \
                    get_acls as _get_acls
from otpme.lib.classes.otpme_host import \
                    get_value_acls as _get_value_acls
from otpme.lib.classes.otpme_host import \
                    get_default_acls as _get_default_acls
from otpme.lib.classes.otpme_host import \
                    get_recursive_default_acls as _get_recursive_default_acls

from otpme.lib.exceptions import *

logger = config.logger

default_callback = config.get_callback()

read_acls = []

write_acls =  [
                "limit_logins",
                "unlimit_logins",
                # On a template: set it in an objecttemplates policy.
                "use",
            ]

read_value_acls = {
                "view"      : [
                                # OTPmeDevice.change_mac() and the show
                                # of a device ask for mac_address.
                                "mac_address",
                                "roles",
                                "tokens",
                                "sync_users",
                                "sync_groups",
                                "sync_roles",
                                "dynamic_groups",
                                "accessgroups",
                                "logins_limited",
                            ],
                # The other direction: not what this host holds, but
                # who holds this host.
                "find"      : [
                                "roles",
                                "groups",
                                "accessgroups",
                                "shares",
                            ],
            }

write_value_acls = {
                "add"       : [
                                "sync_user",
                                "sync_group",
                                "sync_role",
                                "dynamic_group",
                            ],
                "set"        : [
                                "config",
                            ],
                "edit"       : [
                                "mac_address",
                            ],
                "remove"    : [
                                "sync_user",
                                "sync_group",
                                "sync_role",
                                "dynamic_group",
                            ],
                "enable"    : [
                                "sync_users",
                                "sync_by_login_token",
                            ],
                "disable"   : [
                                "sync_users",
                                "sync_by_login_token",
                             ],
            }

default_acls = []

recursive_default_acls = []

commands = {
    'add'   : {
            'default'    : {
                'missing'    : {
                    'method'            : 'add',
                    'oargs'             : [
                                            'unit',
                                            'country',
                                            'state',
                                            'locality',
                                            'organization',
                                            'ou',
                                            'email',
                                            'key_len',
                                            'valid',
                                            'template_name',
                                            'no_template',
                                        ],
                    'job_type'          : 'process',
                    },
                'exists'    : {
                    'method'            : 'add',
                    'job_type'          : 'process',
                    },
                },
            },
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
    'show'   : {
            'default'    : {
                'missing'    : {
                    'method'            : cli.show_getter("host"),
                    'args'              : ['realm'],
                    'oargs'              : [
                                        'max_len',
                                        'show_all',
                                        'output_fields',
                                        'max_policies',
                                        'max_tokens',
                                        'max_roles',
                                        'limit',
                                        'search_regex',
                                        'sort_by',
                                        'reverse',
                                        'header',
                                        'csv',
                                        'csv_sep',
                                        'realm',
                                        'site',
                                        'show_templates',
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
                    'method'            : cli.list_getter("host"),
                    'oargs'              : [
                                        'reverse',
                                        'show_all',
                                        'attribute',
                                        'search_regex',
                                        'sort_by',
                                        'show_templates',
                                        ],
                    'job_type'          : None,
                    },
                'exists'    : {
                    'method'            : cli.list_getter("host"),
                    'oargs'              : [
                                        'reverse',
                                        'show_all',
                                        'attribute',
                                        'search_regex',
                                        'sort_by',
                                        'show_templates',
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
                    'job_type'          : 'thread',
                    },
                },
            },
    'disable'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable',
                    'job_type'          : 'thread',
                    },
                },
            },
    'show_ldif'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_ldif',
                    'oargs'             : ['attributes'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'move'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'move',
                    'args'              : ['new_unit'],
                    'oargs'             : ['keep_acls'],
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
    'dump_cert'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_cert',
                    'job_type'          : 'process',
                    },
                },
            },
    'dump_ca_chain'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_ca_chain',
                    'job_type'          : 'process',
                    },
                },
            },
    'mac'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_mac',
                    'args'              : ['mac_address'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'list_auto_remove'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_auto_remove',
                    'job_type'          : 'thread',
                    },
                },
            },
    'add_token'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_token',
                    'args'              : ['token_path'],
                    'oargs'             : ['token_options', 'login_interfaces', 'sign', 'tags', 'auto_sign', 'auto_remove'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'remove_token'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_token',
                    'args'              : ['token_path'],
                    'oargs'             : [ 'keep_sign'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'add_role'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_role',
                    'args'              : ['role_name'],
                    'oargs'             : ['auto_remove'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'remove_role'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_role',
                    'args'              : ['role_name'],
                    'job_type'          : 'thread',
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
    'add_sync_user'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_sync_user',
                    'args'              : ['user_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_sync_user'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_sync_user',
                    'args'              : ['user_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'public_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_public_key',
                    'oargs'            : ['public_key'],
                    'job_type'          : 'process',
                    },
                },
            },
    'get_public_key'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_public_key',
                    'job_type'          : 'thread',
                    },
                },
            },
    'renew_cert'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'renew_cert',
                    'oargs'            : ['cert_req'],
                    'job_type'          : 'process',
                    },
                },
            },
    'get_ssh_authorized_keys'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_ssh_authorized_keys',
                    'oargs'             : ['user'],
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_jotp'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_jotp',
                    'job_type'          : 'thread',
                    },
                },
            },
    'disable_jotp'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_jotp',
                    'job_type'          : 'thread',
                    },
                },
            },
    'enable_lotp'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_lotp',
                    'job_type'          : 'thread',
                    },
                },
            },
    'disable_lotp'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_lotp',
                    'job_type'          : 'thread',
                    },
                },
            },
    'enable_jotp_rejoin'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_jotp_rejoin',
                    'job_type'          : 'thread',
                    },
                },
            },
    'disable_jotp_rejoin'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_jotp_rejoin',
                    'job_type'          : 'thread',
                    },
                },
            },
    'gen_jotp'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'renew_jotp',
                    'job_type'          : 'thread',
                    },
                },
            },
    'add_sync_group'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_sync_group',
                    'args'              : ['group_name'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'remove_sync_group'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_sync_group',
                    'args'              : ['group_name'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'add_sync_role'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_sync_role',
                    'args'              : ['role_name'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'remove_sync_role'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_sync_role',
                    'args'              : ['role_name'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'enable_sync_users'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_sync_users',
                    'job_type'          : 'thread',
                    },
                },
            },
    'disable_sync_users'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_sync_users',
                    'job_type'          : 'thread',
                    },
                },
            },
    'enable_sync_by_login_token'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_sync_by_login_token',
                    'job_type'          : 'thread',
                    },
                },
            },
    'disable_sync_by_login_token'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_sync_by_login_token',
                    'job_type'          : 'thread',
                    },
                },
            },
    'limit_logins'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'limit_logins',
                    'job_type'          : 'thread',
                    },
                },
            },
    'unlimit_logins'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'unlimit_logins',
                    'job_type'          : 'thread',
                    },
                },
            },
    'list_sync_users'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_sync_users',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'return_type':'name'},
                    'job_type'          : 'thread',
                    },
                },
            },
    'list_sync_groups'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_sync_groups',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'return_type':'name'},
                    'job_type'          : 'thread',
                    },
                },
            },
    'list_sync_roles'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_sync_roles',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'return_type':'name'},
                    'job_type'          : 'thread',
                    },
                },
            },
    'list_users'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_token_users',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'return_type':'name'},
                    'job_type'          : 'thread',
                    },
                },
            },
    'list_tokens'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_tokens',
                    'oargs'             : ['return_type', 'token_types'],
                    'dargs'             : {'return_type':'rel_path', 'skip_disabled':False},
                    'job_type'          : 'process',
                    },
                },
            },
    'list_roles'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_roles',
                    'oargs'             : ['recursive'],
                    'job_type'          : 'process',
                    },
                },
            },
    'find_roles'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_objects',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'object_type':'role', 'return_type':'name'},
                    'job_type'          : 'thread',
                    },
                },
            },
    'find_groups'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_objects',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'object_type':'group', 'return_type':'name'},
                    'job_type'          : 'thread',
                    },
                },
            },
    'find_accessgroups'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_objects',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'object_type':'accessgroup', 'return_type':'name'},
                    'job_type'          : 'thread',
                    },
                },
            },
    'find_shares'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_objects',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'object_type':'share', 'return_type':'name'},
                    'job_type'          : 'thread',
                    },
                },
            },
    'find_passwords'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_objects',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'object_type':'pass', 'return_type':'name'},
                    'job_type'          : 'thread',
                    },
                },
            },
    'show_password'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_password',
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
    'list_dynamic_groups'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_dynamic_groups',
                    'job_type'          : 'thread',
                    },
                },
            },
    'add_extension'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_extension',
                    'args'              : ['extension'],
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_extension'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_extension',
                    'args'              : ['extension'],
                    'job_type'          : 'process',
                    },
                },
            },
    'add_attribute'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_attribute',
                    'args'              : ['attribute'],
                    'oargs'             : ['value'],
                    'job_type'          : 'process',
                    },
                },
            },
    'del_attribute'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'del_attribute',
                    'args'              : ['attribute'],
                    'oargs'             : ['value'],
                    'job_type'          : 'process',
                    },
                },
            },
    'add_object_class'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_object_class',
                    'args'              : ['object_class'],
                    'job_type'          : 'process',
                    },
                },
            },
    'del_object_class'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'del_object_class',
                    'args'              : ['object_class'],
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
    'description'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_description',
                    'oargs'             : ['description'],
                    'job_type'          : 'thread',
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
    '_list_valid_object_classes'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_valid_object_classes',
                    'job_type'          : 'thread',
                    },
                },
            },
    '_list_valid_attributes'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_valid_attributes',
                    'job_type'          : 'thread',
                    },
                },
            },
    '_show_object_classes'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_object_classes',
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
    }

def get_acls(split=False, **kwargs):
    """ Get all supported object ACLs """
    if split:
        otpme_host_read_acls, \
        otpme_host_write_acls = _get_acls(split=split, **kwargs)
        _read_acls = otpme_acl.merge_acls(read_acls, otpme_host_read_acls)
        _write_acls = otpme_acl.merge_acls(write_acls, otpme_host_write_acls)
        return _read_acls, _write_acls
    otpme_host_acls = _get_acls(**kwargs)
    _acls = otpme_acl.merge_acls(read_acls, write_acls)
    _acls = otpme_acl.merge_acls(_acls, otpme_host_acls)
    return _acls

def __get_value_acls(split=False, **kwargs):
    """ Get all supported object value ACLs """
    if split:
        otpme_host_read_value_acls, \
        otpme_host_write_value_acls = _get_value_acls(split=split, **kwargs)
        _read_value_acls = otpme_acl.merge_value_acls(read_value_acls,
                                                    otpme_host_read_value_acls)
        _write_value__acls = otpme_acl.merge_value_acls(write_value_acls,
                                                        otpme_host_write_value_acls)
        return _read_value_acls, _write_value__acls
    otpme_host_value_acls = _get_value_acls(**kwargs)
    _acls = otpme_acl.merge_value_acls(read_value_acls, write_value_acls)
    _acls = otpme_acl.merge_value_acls(_acls, otpme_host_value_acls)
    return _acls

def get_value_acls(split=False, **kwargs):
    from otpme.lib.extensions import utils
    result = __get_value_acls(split=split, **kwargs)
    config_params = config.get_config_parameters("host")
    if split:
        read_acls = result[0]['view']
        add_acls = result[1]['add']
        edit_acls = result[1]['edit']
        set_acls = result[1]['set']
        del_acls = result[1]['delete']
    else:
        read_acls = result['view']
        add_acls = result['add']
        edit_acls = result['edit']
        set_acls = result['set']
        del_acls = result['delete']
    for x in config_params:
        acl = f"config:{x}"
        read_acls.append(acl)
        set_acls.append(acl)
    # Get extension value ACLs.
    value_acls = utils.get_value_acls("host")
    for a in value_acls:
        for acl in value_acls[a]:
            add_acls.append(acl)
            read_acls.append(acl)
            edit_acls.append(acl)
            del_acls.append(acl)
    return result

def get_default_acls():
    """ Get all supported object default ACLs """
    otpme_host_default_acls = _get_default_acls()
    _acls = otpme_acl.merge_acls(default_acls, otpme_host_default_acls)
    _acls += config.get_default_acls("host")
    return _acls

def get_recursive_default_acls():
    """ Get all supported object recursive default ACLs """
    otpme_host_recursive_default_acls = _get_recursive_default_acls()
    _acls = otpme_acl.merge_acls(recursive_default_acls,
                                otpme_host_recursive_default_acls)
    _acls += config.get_recursive_default_acls("host")
    return _acls

#REGISTER_BEFORE = ['otpme.lib.policy']
REGISTER_BEFORE = []
REGISTER_AFTER = ["otpme.lib.classes.unit"]

DEFAULT_UNIT = "hosts"
HOST_TEMPLATE = "host_template"

def register():
    register_oid()
    config.register_config_parameter(name="max_host_name_len",
                                    ctype=int,
                                    default_value=64,
                                    setter=name_len_setter,
                                    object_types=['site', 'unit'])
    register_cert_renew_parameters()
    register_hooks()
    register_backend()
    register_template()
    register_object_unit()
    register_sync_settings()
    register_commands("host", commands)
    # Read by the sync, which writes down the key a host is held to
    # (host_key_pins.py), for all hosts in one search. Public, so every
    # view gets it.
    config.register_index_attribute("public_key", sync=True,
                                    object_types=["host"])
    # The configuration management of a host: its jobs and what came of
    # them. Pulled in here because the objects belong to hosts and this
    # module is registered early enough for the index to learn their
    # object types.
    register_module("otpme.lib.classes.data_objects.conf_job")
    register_module("otpme.lib.classes.data_objects.conf_result")
    register_module("otpme.lib.classes.data_objects.host_inventory")
    # Looked up when a device or a host is recognised by its address,
    # which happens where the login is answered. Written by
    # OTPmeDevice.change_mac(), which a device runs as well, see
    # device.py.
    config.register_index_attribute("mac_address", sync=["node:untrusted"],
                                    object_types=["host"])
    host_types = ["host"]
    # Shown by the management interface, searched by nothing else.
    config.register_index_attribute("sync_group", sync=["node:untrusted"],
                                    object_types=host_types)
    config.register_index_attribute("sync_role", sync=["node:untrusted"],
                                    object_types=host_types)
    # A host is told whether it may log in every user or only the ones
    # it holds tokens for, about itself (HOST_SELF_SYNC_FIELDS). The
    # client and the node carry it too, see there.
    config.register_index_attribute("logins_limited", sync=True,
                                    object_types=host_types)
    # Whose home directory this host syncs. The role and the group name
    # sync users as well, see there.
    config.register_index_attribute("sync_user", sync=["node:untrusted"],
                                    object_types=host_types)
    # The system a host runs is not here but in host_inventory, with
    # its packages and its hardware, see there why.
    config.register_recursive_default_acl("site", "+host")
    config.register_default_acl("unit", "+host")
    config.register_recursive_default_acl("unit", "+host")

def register_cert_renew_parameters():
    """ How long a host certificate is good and when it is renewed, see
    host_cert_renew.py. Read on the node, from the host object up to the
    site: the host is told, it does not decide. """
    object_types = ['site', 'unit', 'host']
    def make_time_setter(error_msg):
        def time_setter(value, **kwargs):
            from otpme.lib.humanize import units
            try:
                value = units.time2int(value, time_unit="s")
            except Exception as err:
                raise ValueError(error_msg) from err
            if value < 86400:
                msg = _("The lowest value is one day.")
                raise ValueError(msg)
            return value
        return time_setter
    def time_getter(value, **kwargs):
        from otpme.lib.humanize import units
        return units.int2time(value, time_unit="s")[0]
    # Unset, a host certificate is good for default_host_validity days.
    config.register_config_parameter(name="host_cert_valid",
                                    ctype=int,
                                    setter=make_time_setter(_("Invalid host certificate validity.")),
                                    getter=time_getter,
                                    object_types=object_types)
    config.register_config_parameter(name="host_cert_renew",
                                    ctype=int,
                                    setter=make_time_setter(_("Invalid host certificate renew time.")),
                                    getter=time_getter,
                                    default_value=HOST_CERT_RENEW,
                                    object_types=object_types)
    config.register_config_parameter(name="host_cert_key_renew",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=object_types)
    # A day every host certificate made before it is renewed on, see
    # host_cert_renew.renew_due(). Written like a date of otpme-inventory
    # and kept as the start of that day.
    def renew_at_setter(value, **kwargs):
        from otpme.lib.inventory import parse_date
        try:
            return parse_date(str(value))
        except Exception as err:
            raise ValueError(str(err)) from err
    def renew_at_getter(value, **kwargs):
        import time
        return time.strftime("%Y-%m-%d", time.localtime(int(value)))
    config.register_config_parameter(name="host_cert_renew_at",
                                    ctype=int,
                                    setter=renew_at_setter,
                                    getter=renew_at_getter,
                                    object_types=object_types)

def register_template():
    config.register_object_template("host", HOST_TEMPLATE)

def register_object_unit():
    """ Register default unit for this object type. """
    config.register_default_unit("host", DEFAULT_UNIT)
    config.register_base_object("unit", DEFAULT_UNIT)

def register_oid():
    full_oid_schema = [ 'realm', 'site', 'unit', 'name' ]
    # Host and node names are unique in the realm (see OTPmeHost.add()),
    # so the read OID needs no site, like the one of a group.
    read_oid_schema = [ 'realm', 'name' ]
    # OID regex stuff.
    unit_path_re = oid.object_regex['unit']['path']
    realm_name_re = oid.object_regex['realm']['name']
    site_name_re = oid.object_regex['site']['name']
    unit_name_re = oid.object_regex['unit']['name']
    host_name_re = '([0-9a-z]([0-9a-z_.-]*[0-9a-z]){0,})'
    host_path_re = f'{unit_path_re}[/]{host_name_re}'
    # An OID is not a path, see accessgroup.py: no leading slash. The
    # read OID is "host|<realm>/<host>", the full one has site and
    # unit. "host|<realm>/<site>/<host>", the read OID of before, is
    # taken as well: decode_oid() makes the new one of it.
    #host_oid_re = f'host|{host_path_re}'
    host_oid_re = (f'host[|]{realm_name_re}[/]'
                f'({site_name_re}([/]{unit_name_re})*[/])?{host_name_re}')
    oid.register_oid_schema(object_type="host",
                            full_schema=full_oid_schema,
                            read_schema=read_oid_schema,
                            name_regex=host_name_re,
                            path_regex=host_path_re,
                            oid_regex=host_oid_re)
    rel_path_getter = lambda x: x[2:]
    oid.register_rel_path_getter(object_type="host",
                                getter=rel_path_getter)

def register_hooks():
    config.register_auth_on_action_hook("host", "join")
    config.register_auth_on_action_hook("host", "leave")
    config.register_auth_on_action_hook("host", "add_role")
    config.register_auth_on_action_hook("host", "remove_role")
    config.register_auth_on_action_hook("host", "add_token")
    config.register_auth_on_action_hook("host", "remove_token")
    config.register_auth_on_action_hook("host", "revoke_cert")
    config.register_auth_on_action_hook("host", "renew_cert")
    config.register_auth_on_action_hook("host", "limit_logins")
    config.register_auth_on_action_hook("host", "unlimit_logins")
    config.register_auth_on_action_hook("host", "change_public_key")
    # OTPmeDevice.change_mac(), see device.py.
    config.register_auth_on_action_hook("host", "change_mac")
    # Run by OTPmeHost.enable_jotp() etc. and refused by add_hook() as
    # unknown before they were registered.
    config.register_auth_on_action_hook("host", "enable_jotp")
    config.register_auth_on_action_hook("host", "disable_jotp")
    config.register_auth_on_action_hook("host", "enable_lotp")
    config.register_auth_on_action_hook("host", "disable_lotp")
    config.register_auth_on_action_hook("host", "enable_jotp_rejoin")
    config.register_auth_on_action_hook("host", "disable_jotp_rejoin")
    config.register_auth_on_action_hook("host", "gen_jotp")
    config.register_auth_on_action_hook("host", "add_dynamic_group")
    config.register_auth_on_action_hook("host", "remove_dynamic_group")
    config.register_auth_on_action_hook("host", "add_sync_group")
    config.register_auth_on_action_hook("host", "remove_sync_group")
    config.register_auth_on_action_hook("host", "add_sync_role")
    config.register_auth_on_action_hook("host", "remove_sync_role")
    config.register_auth_on_action_hook("host", "enable_sync_users")
    config.register_auth_on_action_hook("host", "disable_sync_users")
    config.register_auth_on_action_hook("host", "enable_sync_by_login_token")
    config.register_auth_on_action_hook("host", "disable_sync_by_login_token")
    config.register_auth_on_action_hook("host", "set_config_parameter")

def register_backend():
    """ Register object for the file backend. """
    host_dir_extension = "host"
    def path_getter(host_oid, host_uuid):
        return backend.config_path_getter(host_oid, host_dir_extension)
    def index_rebuild(objects):
        after = [
                'realm',
                'site',
                'unit',
                'group',
                'ca',
                'node',
                ]
        return backend.rebuild_object_index("host", objects, after)
    # Register object to config.
    # Version 2: the public key is in the index, see
    # OTPmeHost.upgrade_to_2(). Version 4: SYNC_USERS_ENABLED, see
    # Host.upgrade_to_4().
    config.register_object_type(object_type="host",
                            version=4,
                            tree_object=True,
                            uniq_name=True,
                            add_after=["node"],
                            sync_after=["node", "user", "token"],
                            object_cache=1024,
                            cache_region="tree_object",
                            backup_attributes=['realm', 'site', 'name'])
    # Register object to backend.
    class_getter = lambda: Host
    backend.register_object_type(object_type="host",
                                dir_name_extension=host_dir_extension,
                                class_getter=class_getter,
                                index_rebuild_func=index_rebuild,
                                path_getter=path_getter)

def register_sync_settings():
    """ Register sync settings. """
    config.register_object_sync(host_type="node", object_type="host")
    config.register_object_sync(host_type="host", object_type="host")

@match_class_typing
class Host(OTPmeHost, OTPmeDevice):
    """ OTPme host object. """
    commands = commands

    @classmethod
    def get_backup_data(cls, object_id, object_uuid, object_config, file_content):
        result = backend.search(object_type="accessgroup",
                                attribute="host",
                                value=object_uuid,
                                realm=config.realm,
                                site=config.site,
                                return_type="uuid")
        file_content['accessgroups'] = result
        result = backend.search(object_type="role",
                                attribute="host",
                                value=object_uuid,
                                realm=config.realm,
                                return_type="uuid")
        file_content['roles'] = result
        return file_content

    @classmethod
    def restore_object_data(cls, object_id, object_uuid, object_data, callback):
        for object_type in ['accessgroups', 'roles']:
            try:
                uuids = object_data[object_type]
            except KeyError:
                continue
            for uuid in uuids:
                x = backend.get_object(uuid=uuid)
                if not x:
                    continue
                x.add_host(host_name=object_id.name,
                            host_uuid=object_uuid,
                            force=True,
                            verify_acls=False,
                            changelog=False,
                            callback=callback)
                x._write(callback=callback)

    def __init__(
        self,
        object_id: Union[oid.OTPmeOid, None]=None,
        name: Union[str,None]=None,
        path: Union[str,None]=None,
        unit: Union[str,None]=None,
        realm: Union[str,None]=None,
        site: Union[str,None]=None,
        **kwargs,
        ):
        # Set our type (used in parent class)
        self.type = "host"

        # Call parent class init.
        super().__init__(object_id=object_id,
                                        realm=realm,
                                        site=site,
                                        unit=unit,
                                        name=name,
                                        path=path,
                                        **kwargs)
        # Get ACLs.
        self._acls = get_acls()
        self._value_acls = get_value_acls()
        self._default_acls = get_default_acls()
        self._recursive_default_acls = get_recursive_default_acls()

        self.logins_limited = True
        self.sync_by_login_token = True
        self.sync_users_enabled = False
        self.mac_address = None
        # The certificate signed for the host and not yet confirmed by
        # it, see host_cert_renew.py.
        self.pending_cert = None

        self.handle_cert_loading = True
        self.handle_key_loading = True
        self.handle_public_key_loading = True
        self.handle_private_key_loading = True

        self._sync_fields = {
                    'host'  : {
                        'trusted'  : [
                            "ADDRESS",
                            "EXTENSIONS",
                            "OBJECT_CLASSES",
                            "PUBLIC_KEY",
                            "JOIN_DATE",
                            "JOIN_NODE",
                            "JOIN_NODE_CACHE",
                            "JOIN_TOKEN",
                            "JOIN_TOKEN_CACHE",
                            "DYNAMIC_GROUPS",
                            "CONFIG_PARAMS:backupd_max_conn",
                            "CONFIG_PARAMS:socket_backlog",
                            "CONFIG_PARAMS:max_decompressed_size",
                            # Read by confd on the host, see
                            # get_inventory_site().
                            "CONFIG_PARAMS:inventory_site",
                            ],
                        'sso_host'  : [
                                "CONFIG_PARAMS:httpd_workers",
                                "CONFIG_PARAMS:httpd_socket_uri",
                                "CONFIG_PARAMS:httpd_ssl_workers",
                                "CONFIG_PARAMS:httpd_ssl_socket_uri",
                                "CONFIG_PARAMS:httpd_access_log",
                                ],
                        },

                    'node'  : {
                        'untrusted'  : [
                            "ADDRESS",
                            "EXTENSIONS",
                            "OBJECT_CLASSES",
                            "PUBLIC_KEY",
                            "JOIN_DATE",
                            "JOIN_NODE",
                            "JOIN_NODE_CACHE",
                            "JOIN_TOKEN",
                            "JOIN_TOKEN_CACHE",
                            "DYNAMIC_GROUPS",
                            "MAC_ADDRESS",
                            "CONFIG_PARAMS:vlans",
                            # See inventory_read_allowed().
                            "CONFIG_PARAMS:allow_inventory",
                            ]
                        },
                    }

    def _get_object_config(self):
        """ Get object config dict. """
        host_config = {
                        'MAC_ADDRESS'               : {
                                                        'var_name'  : 'mac_address',
                                                        'type'      : str,
                                                        'required'  : False,
                                                    },

                        'SYNC_USERS'                 : {
                                                        'var_name'  : 'sync_users',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'SYNC_GROUPS'               : {
                                                        'var_name'  : 'sync_groups',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'SYNC_ROLES'                : {
                                                        'var_name'  : 'sync_roles',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'SYNC_USERS_ENABLED'       : {
                                                        'var_name'  : 'sync_users_enabled',
                                                        'type'      : bool,
                                                        'required'  : False,
                                                    },
                        'SYNC_BY_LOGIN_TOKEN'      : {
                                                        'var_name'  : 'sync_by_login_token',
                                                        'type'      : bool,
                                                        'required'  : False,
                                                    },
                        'PENDING_CERT'              : {
                                                        'var_name'  : 'pending_cert',
                                                        'type'      : str,
                                                        'required'  : False,
                                                        'encoding'  : 'BASE64',
                                                    },
                        }

        # Use parent class method to merge host config.
        return OTPmeHost._get_object_config(self, object_config=host_config)

    def get_sync_parameters(self, realm: str, site: str, peer_uuid: str):
        """ Get data to build sync list. """
        # Get sync paramters via parten class.
        sync_params = super().get_sync_parameters(realm, site, peer_uuid)
        skip_admin = sync_params['skip_admin']
        sync_object_types = sync_params['object_types']
        # Tokens/users to include.
        user_uuids = []
        token_uuids = []
        include_uuids = {}
        checksum_only_types = []
        # The one access group a host reads: authorize_token() asks the
        # REALM group of our own site which login interfaces a token may
        # use. It is named here instead of registered as an object type,
        # so the host gets that group and not all of them, and gets it
        # again whenever it changes.
        if realm == self.realm and site == self.site:
            realm_ag_uuids = backend.search(object_type="accessgroup",
                                            attribute="name",
                                            value=config.realm_access_group,
                                            return_type="uuid",
                                            realm=self.realm,
                                            site=self.site)
            if realm_ag_uuids:
                include_uuids['accessgroup'] = list(realm_ag_uuids)
                # Named objects arrive outside object_types, and the
                # receiving side drops a type it does not know.
                valid_object_types = sync_params['valid_object_types']
                if "accessgroup" not in valid_object_types:
                    valid_object_types.append("accessgroup")
        # The users this host only has to know, without their tokens.
        sync_user_uuids = []
        # Sync token/users by login token: only the ones that may log in
        # here. With logins limited the tokens assigned to the host
        # (directly or via roles), otherwise these and the tokens of the
        # REALM accessgroup. Without it all users and tokens are synced,
        # and the sync users would add nothing to that.
        if self.sync_by_login_token:
            # Taken out of the full sync, or the selection below would be
            # covered by it.
            try:
                sync_object_types.remove("user")
            except ValueError:
                pass
            checksum_only_types.append("user")
            try:
                sync_object_types.remove("token")
            except ValueError:
                pass
            checksum_only_types.append("token")
            if not self.logins_limited:
                # Get users/tokens to sync from REALM accessgroup.
                result = backend.search(object_type="accessgroup",
                                        attribute="name",
                                        value=config.realm_access_group,
                                        return_type="instance",
                                        realm=config.realm,
                                        site=self.site)
                if not result:
                    msg = _("Unable to find realm accessgroup: {config_realm_access_group}")
                    msg = msg.format(config_realm_access_group=config.realm_access_group)
                    raise OTPmeException(msg)

                realm_access_group = result[0]
                # Get tokens to sync form accessgroup.
                token_uuids += realm_access_group.get_tokens(include_roles=True,
                                                            skip_disabled=False,
                                                            return_type="uuid")
                # Get users to sync form accessgroup.
                user_uuids += realm_access_group.get_token_users(include_roles=True,
                                                                skip_disabled=False,
                                                                return_type="uuid")
            # Get token users to sync from host.
            user_uuids += self.get_token_users(include_roles=True,
                                            skip_disabled=False,
                                            return_type="uuid")
            # Get tokens to sync from host.
            token_uuids += self.get_tokens(include_roles=True,
                                        skip_disabled=False,
                                        return_type="uuid")
            if self.sync_users_enabled:
                sync_user_uuids = self.get_sync_user_uuids()

        # Check for admin user/token to sync.
        admin_user = None
        admin_token = backend.get_object(uuid=config.admin_token_uuid)
        if admin_token:
            admin_user = backend.get_object(uuid=admin_token.owner_uuid)
        if admin_user:
            if skip_admin:
                try:
                    user_uuids.remove(admin_user.uuid)
                except ValueError:
                    pass
                try:
                    token_uuids.remove(admin_token.uuid)
                except ValueError:
                    pass
                sync_user_uuids = [x for x in sync_user_uuids
                                    if x != admin_user.uuid]
            else:
                if admin_user.uuid not in user_uuids:
                    user_uuids.append(admin_user.uuid)
                if admin_token.uuid not in token_uuids:
                    token_uuids.append(admin_token.uuid)

        # The default tokens of the users who may log in, and the
        # destinations of their link tokens. Not of the sync users: no
        # token of theirs comes to the host.
        return_attributes = ['default_token']
        result = backend.search(object_type="user",
                                attribute="uuid",
                                values=user_uuids,
                                return_attributes=return_attributes)
        if result:
            token_uuids += result

        return_attributes = ['destination_token']
        result = backend.search(object_type="token",
                                attribute="uuid",
                                values=token_uuids,
                                return_attributes=return_attributes)
        if result:
            token_uuids += result

        user_uuids += sync_user_uuids
        if user_uuids:
            include_uuids['user'] = list(set(user_uuids))
        if token_uuids:
            include_uuids['token'] = list(set(token_uuids))

        # Build sync parameters.
        sync_params['include_uuids'] = include_uuids
        sync_params['object_types'] = sync_object_types
        sync_params['checksum_only_types'] = checksum_only_types
        return sync_params

    def get_sync_user_uuids(self):
        """ The sync users of this host: the users it only has to know,
        e.g. the owner of a file or the member of a password store whose
        public key it needs. Only the users, so they do not log in here
        by this. Who may log in is what the tokens and roles of the host
        and the REALM accessgroup say, see get_sync_parameters(). """
        user_uuids = []
        # The sync users of the host and of its roles.
        user_uuids += self.get_sync_users(include_roles=True,
                                        skip_disabled=False,
                                        return_type="uuid")
        for group_uuid in self.sync_groups:
            x_group = backend.get_object(uuid=group_uuid)
            if not x_group:
                continue
            # The sync users of the group and of its roles.
            user_uuids += x_group.get_sync_users(include_roles=True,
                                                skip_disabled=False,
                                                return_type="uuid")
            # The owners of its tokens.
            user_uuids += x_group.get_token_users(include_roles=True,
                                                skip_disabled=False,
                                                return_type="uuid")
            # The users whose default group it is.
            user_uuids += x_group.default_group_users
        for role_uuid in self.sync_roles:
            x_role = backend.get_object(uuid=role_uuid)
            if not x_role:
                continue
            # The sync users of the role and the owners of its tokens,
            # also those of the roles in it.
            user_uuids += x_role.get_sync_users(include_roles=True,
                                                skip_disabled=False,
                                                return_type="uuid")
            user_uuids += x_role.get_token_users(include_roles=True,
                                                skip_disabled=False,
                                                return_type="uuid")
        return user_uuids

    def upgrade_to_4(self, object_config):
        """ Version 4: SYNC_GROUPS_ENABLED is SYNC_USERS_ENABLED. It
        switches all sync users on and off now, not only those of the
        sync groups, see get_sync_parameters(). """
        try:
            enabled = object_config.pop('SYNC_GROUPS_ENABLED')
        except KeyError:
            return
        object_config['SYNC_USERS_ENABLED'] = enabled

    def downgrade_to_3(self, object_config):
        """ A peer of version 3 knows the old name. """
        try:
            enabled = object_config.pop('SYNC_USERS_ENABLED')
        except KeyError:
            return
        object_config['SYNC_GROUPS_ENABLED'] = enabled

    def get_cert_renew_settings(self):
        """ host_cert_renew (seconds), host_cert_key_renew and
        host_cert_renew_at (timestamp or None), as they are for this
        host. """
        cert_renew = self.get_config_parameter("host_cert_renew",
                                                apply_getter=False)
        if cert_renew is None:
            cert_renew = HOST_CERT_RENEW
        key_renew = self.get_config_parameter("host_cert_key_renew")
        renew_at = self.get_config_parameter("host_cert_renew_at",
                                            apply_getter=False)
        if renew_at is not None:
            renew_at = int(renew_at)
        return int(cert_renew), bool(key_renew), renew_at

    def get_cert_renew_status(self):
        """ What syncd tells the host on get_cert_renew. The fingerprints
        let a host that cannot confirm see what the node holds. """
        from otpme.lib import host_cert_renew
        cert_renew, \
        key_renew, \
        renew_at = self.get_cert_renew_settings()
        renew = False
        if self.cert:
            renew = host_cert_renew.renew_due(self.cert, cert_renew,
                                            renew_at=renew_at)
        status = {
                'renew'         : renew,
                'key_renew'     : key_renew,
                'cert_fp'       : host_cert_renew.fingerprint(self.cert),
                'pending_fp'    : host_cert_renew.fingerprint(self.pending_cert),
                }
        return status

    def _revoke_pending_cert(self, callback: JobCallback=default_callback):
        """ Revoke the pending certificate, it is of no use any more. """
        if not self.pending_cert:
            return
        pending_cert = self.pending_cert
        self.pending_cert = None
        self._cache(callback=callback)
        if self.revoke_issued_cert(pending_cert, callback=callback):
            return
        log_msg = _("Unable to revoke pending certificate of host: {host}", log=True)[1]
        log_msg = log_msg.format(host=self.fqdn)
        logger.warning(log_msg)

    @object_lock(full_lock=True)
    @backend.transaction
    def request_renew_cert(
        self,
        cert_req: str,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Step 1 of the renewal by the host, see host_cert_renew.py:
        sign the request and keep the certificate as pending. The old one
        stays good. """
        from otpme.lib import host_cert_renew
        from otpme.lib.host_cert_renew import CertRenewRefused
        if not self.enabled:
            raise CertRenewRefused(host_cert_renew.CERT_HOST_DISABLED)
        cert_renew, \
        key_renew, \
        renew_at = self.get_cert_renew_settings()
        action = host_cert_renew.check_request(fqdn=self.fqdn,
                                            cert_req=cert_req,
                                            current_cert=self.cert,
                                            pending_cert=self.pending_cert,
                                            renew=cert_renew,
                                            key_renew=key_renew,
                                            renew_at=renew_at)
        if action == "pending":
            return self.pending_cert
        # Another request: the certificate of the last one is not wanted.
        self._revoke_pending_cert(callback=callback)
        site = backend.get_object(object_type="site", uuid=config.site_uuid)
        site_ca = backend.get_object(object_type="ca", uuid=site.ca)
        if not site_ca:
            raise CertRenewRefused(host_cert_renew.CERT_RENEW_FAILED,
                                    _("Problem loading site CA."))
        cert, \
        key = site_ca.create_host_cert(cn=self.fqdn,
                                    host_type=self.type,
                                    valid=self.get_cert_validity(),
                                    cert_req=cert_req,
                                    verify_acls=False,
                                    callback=callback)
        self.pending_cert = cert
        self._cache(callback=callback)
        return cert

    @object_lock(full_lock=True)
    @backend.transaction
    def confirm_renew_cert(
        self,
        cert: str,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Step 2: the host showed the pending certificate as its TLS
        client certificate (<cert>). It is now the one of the host, and
        the old one is revoked.

        A certificate that already is the one of the host is confirmed
        again: the host stopped before the answer arrived. Also when the
        host was disabled since, it was confirmed before that. """
        from otpme.lib import host_cert_renew
        from otpme.lib.host_cert_renew import CertRenewRefused
        action = host_cert_renew.check_confirm(current_cert=self.cert,
                                            pending_cert=self.pending_cert,
                                            peer_cert=cert)
        if action == "done":
            return True
        if not self.enabled:
            raise CertRenewRefused(host_cert_renew.CERT_HOST_DISABLED)
        old_cert = self.cert
        self.cert = self.pending_cert
        self.pending_cert = None
        self._cache(callback=callback)
        if not self.revoke_issued_cert(old_cert, callback=callback):
            log_msg = _("Unable to revoke old certificate of host: {host}", log=True)[1]
            log_msg = log_msg.format(host=self.fqdn)
            logger.warning(log_msg)
        return True

    @check_acls(['enable:sync_by_login_token'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable sync by login token")
    def enable_sync_by_login_token(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable sync by assigned tokens. """
        if self.sync_by_login_token:
            return callback.error(_("Already enabled."))

        msg = _("Enable sync by login token for host '{host_name}'?: ")
        msg = msg.format(host_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_sync_by_login_token",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.sync_by_login_token = True
        return self._cache(callback=callback)

    @check_acls(['disable:sync_by_login_token'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable sync by login token")
    def disable_sync_by_login_token(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable sync by assigned tokens. """
        if not self.sync_by_login_token:
            return callback.error(_("Already disabled."))

        msg = _("Disable sync by login token for host '{host_name}'?: ")
        msg = msg.format(host_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_sync_by_login_token",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.sync_by_login_token = False
        return self._cache(callback=callback)

    @check_acls(['add:sync_group'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("add sync group {group_name}")
    def add_sync_group(
        self,
        group_name: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Add sync group. """
        result = backend.search(object_type="group",
                                    attribute="name",
                                    value=group_name,
                                    realm=config.realm,
                                    site=config.site,
                                    return_type="uuid")
        if not result:
            msg = _("Unknown group: {group_name}")
            msg = msg.format(group_name=group_name)
            return callback.error(msg)
        group_uuid = result[0]

        if group_uuid in self.sync_groups:
            msg = _("Sync group already assigned: {group_name}")
            msg = msg.format(group_name=group_name)
            return callback.error(msg)

        msg = _("Add sync group '{group_name}' to host '{host_name}'?: ")
        msg = msg.format(group_name=group_name, host_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_sync_group",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.sync_groups.append(group_uuid)
        # Update index.
        self.add_index('sync_group', group_uuid)
        return self._cache(callback=callback)

    @check_acls(['remove:sync_group'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("remove sync group {group_name}")
    def remove_sync_group(
        self,
        group_name: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Remove sync group. """
        result = backend.search(object_type="group",
                                    attribute="name",
                                    value=group_name,
                                    realm=config.realm,
                                    site=config.site,
                                    return_type="uuid")
        if not result:
            msg = _("Unknown group: {group_name}")
            msg = msg.format(group_name=group_name)
            return callback.error(msg)
        group_uuid = result[0]

        if group_uuid not in self.sync_groups:
            msg = _("Sync group not assigned: {group_name}")
            msg = msg.format(group_name=group_name)
            return callback.error(msg)

        msg = _("Remove sync group '{group_name}' from host '{host_name}'?: ")
        msg = msg.format(group_name=group_name, host_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_sync_group",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.sync_groups.remove(group_uuid)
        # Update index.
        self.del_index('sync_group', group_uuid)
        return self._cache(callback=callback)

    @check_acls(['add:sync_role'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("add sync role {role_name}")
    def add_sync_role(
        self,
        role_name: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Add a role whose users are synced to this host.

        It may be a role of another site (<site>/<role>), because the
        members of a password store may be. Its users do not get a
        login here by this, see get_sync_parameters().
        """
        role_uuid = self.get_role_uuid(role_name, callback=callback)
        if not role_uuid:
            return callback.error()

        if role_uuid in self.sync_roles:
            msg = _("Sync role already assigned: {role_name}")
            msg = msg.format(role_name=role_name)
            return callback.error(msg)

        msg = _("Add sync role '{role_name}' to host '{host_name}'?: ")
        msg = msg.format(role_name=role_name, host_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_sync_role",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.sync_roles.append(role_uuid)
        # Update index.
        self.add_index('sync_role', role_uuid)
        return self._cache(callback=callback)

    @check_acls(['remove:sync_role'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("remove sync role {role_name}")
    def remove_sync_role(
        self,
        role_name: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Remove a sync role, by name or by the UUID of one that is gone. """
        if stuff.is_uuid(role_name) and role_name in self.sync_roles:
            role_uuid = role_name
        else:
            role_uuid = self.get_role_uuid(role_name, callback=callback)
            if not role_uuid:
                return callback.error()

        if role_uuid not in self.sync_roles:
            msg = _("Sync role not assigned: {role_name}")
            msg = msg.format(role_name=role_name)
            return callback.error(msg)

        msg = _("Remove sync role '{role_name}' from host '{host_name}'?: ")
        msg = msg.format(role_name=role_name, host_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_sync_role",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.sync_roles.remove(role_uuid)
        # Update index.
        self.del_index('sync_role', role_uuid)
        return self._cache(callback=callback)

    @check_acls(['enable:sync_users'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable sync users")
    def enable_sync_users(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Sync the sync users as well, see get_sync_parameters(). """
        if self.sync_users_enabled:
            return callback.error(_("Already enabled."))

        msg = _("Enable sync users for host '{host_name}'?: ")
        msg = msg.format(host_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_sync_users",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.sync_users_enabled = True
        return self._cache(callback=callback)

    @check_acls(['disable:sync_users'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable sync users")
    def disable_sync_users(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Stop syncing the sync users. The lists stay as they are. """
        if not self.sync_users_enabled:
            return callback.error(_("Already disabled."))

        msg = _("Disable sync users for host '{host_name}'?: ")
        msg = msg.format(host_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_sync_users",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.sync_users_enabled = False
        return self._cache(callback=callback)

    @cli.check_rapi_opts()
    @check_acls(acls=['view:sync_groups'])
    def list_sync_groups(
        self,
        **kwargs,
        ):
        """ Return list with all sync groups assigned to this object. """
        return self.get_sync_groups(**kwargs)

    def get_sync_groups(
        self,
        return_type: str="name",
        skip_disabled: bool=False,
        include_roles: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Get all sync groups assigned to this object. """
        exception = None
        if not return_type in [ 'instance', 'uuid', 'oid', 'name', 'read_oid', 'full_oid']:
            exception = _("Unknown return type: {return_type}")
            exception = exception.format(return_type=return_type)
        if _caller != "API" and return_type == "instance":
            exception = _("Unknown return type: {return_type}")
            exception = exception.format(return_type=return_type)
        if exception:
            if _caller != "API":
                return callback.error(exception)
            else:
                raise Exception(exception)

        result = []
        if self.sync_groups:
            # Remove duplicates.
            group_uuids = sorted(list(set(self.sync_groups)))
            # Search users (return attribute) via user UUID.
            search_attrs = {}
            if skip_disabled:
                search_attrs['enabled'] = {}
                search_attrs['enabled']['value'] = True
            result += backend.search(object_type="group",
                                    attribute="uuid",
                                    values=group_uuids,
                                    attributes=search_attrs,
                                    return_type=return_type)
        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)

        return callback.ok(result)

    @cli.check_rapi_opts()
    @check_acls(acls=['view:sync_roles'])
    def list_sync_roles(
        self,
        **kwargs,
        ):
        """ Return list with all sync roles of this host. """
        return self.get_sync_roles(**kwargs)

    def get_sync_roles(
        self,
        return_type: str="name",
        skip_disabled: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Get the sync roles, a role of another site as <site>/<name>. """
        exception = None
        if return_type not in ['instance', 'uuid', 'oid', 'name', 'read_oid', 'full_oid']:
            exception = _("Unknown return type: {return_type}")
            exception = exception.format(return_type=return_type)
        if _caller != "API" and return_type == "instance":
            exception = _("Unknown return type: {return_type}")
            exception = exception.format(return_type=return_type)
        if exception:
            if _caller != "API":
                return callback.error(exception)
            raise Exception(exception)

        result = []
        if self.sync_roles:
            role_uuids = sorted(set(self.sync_roles))
            search_attrs = {}
            if skip_disabled:
                search_attrs['enabled'] = {}
                search_attrs['enabled']['value'] = True
            if return_type == "name":
                roles = backend.search(object_type="role",
                                        attribute="uuid",
                                        values=role_uuids,
                                        attributes=search_attrs,
                                        return_attributes=['name', 'site'])
                for x_uuid in roles:
                    x_name = roles[x_uuid]['name']
                    x_site = roles[x_uuid]['site']
                    if x_site != self.site:
                        x_name = f"{x_site}/{x_name}"
                    result.append(x_name)
                result.sort()
            else:
                result += backend.search(object_type="role",
                                        attribute="uuid",
                                        values=role_uuids,
                                        attributes=search_attrs,
                                        return_type=return_type)
        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)

        return callback.ok(result)

    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("add")
    def add(
        self,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add a host. """
        # Add host.
        add_result = super().add(callback=callback, **kwargs)
        # Check for default accessgroup. We hold its UUID, as with the
        # role below: the setter checked add:host on just that one.
        host_ag = self.get_config_parameter("hosts_accessgroup",
                                            apply_getter=False)
        if host_ag:
            ag = backend.get_object(object_type="accessgroup", uuid=host_ag)
            if ag:
                ag.add_host(host_name=self.name,
                            host_uuid=self.uuid,
                            force=True,
                            verify_acls=False,
                            callback=callback)
                ag._cache(callback=callback)
            else:
                msg = _("Unknown accessgroup: {ag}")
                msg = msg.format(ag=host_ag)
                callback.error(msg)
        # Check for default role. We hold the roles UUID, so resolve it
        # without the getter (which gives us "<site>/<name>").
        host_role = self.get_config_parameter("hosts_role", apply_getter=False)
        if host_role:
            role = backend.get_object(object_type="role", uuid=host_role)
            if role:
                role.add_host(host_name=self.name,
                            host_uuid=self.uuid,
                            force=True,
                            verify_acls=False,
                            callback=callback)
                role._cache(callback=callback)
            else:
                msg = _("Unknown role: {role}")
                msg = msg.format(role=host_role)
                callback.error(msg)
        # The software bundles of new hosts (host_sw_bundles of the unit
        # or the site). Not for a host that was not added.
        if add_result:
            from otpme.lib.classes.swbundle import add_to_default_bundles
            add_to_default_bundles(self, "host", callback=callback)
        return add_result

    def remove_references(self, callback: JobCallback=default_callback):
        """ Take the host out of its access groups and roles.

        Called by OTPmeHost.delete() once the delete is allowed and
        confirmed. It ran first, before the ACL check and the question,
        and stayed done when the delete did not.
        """
        # Check for default accessgroup.
        result = backend.search(object_type="accessgroup",
                                attribute="host",
                                value=self.uuid,
                                realm=config.realm,
                                site=config.site,
                                return_type="instance")
        for ag in result:
            ag.remove_host(host_name=self.name,
                            force=True,
                            verify_acls=False,
                            callback=callback)
            ag._cache(callback=callback)
        # Check for default role.
        result = backend.search(object_type="role",
                                attribute="host",
                                value=self.uuid,
                                realm=config.realm,
                                return_type="instance")
        for role in result:
            role.remove_host(host_name=self.name,
                            host_uuid=self.uuid,
                            force=True,
                            verify_acls=False,
                            callback=callback)
            role._cache(callback=callback)
        # Software bundles.
        from otpme.lib.classes.swbundle import remove_from_bundles
        remove_from_bundles(self, "host", callback=callback)

    def remove_orphans(
        self,
        extra_ref_lists: Union[list,None]=None,
        **kwargs,
        ):
        """ Remove orphan UUIDs.

        The three lists only a host has. All are read when the sync list
        for this host is built (get_sync_parameters()), so a user, a
        group or a role that is gone is looked up there at every sync.
        """
        ref_lists = [
                ('sync_users', 'user', None),
                ('sync_groups', 'group', None),
                ('sync_roles', 'role', None),
                ]
        ref_lists += extra_ref_lists or []
        return super().remove_orphans(extra_ref_lists=ref_lists, **kwargs)

    def show_config( self, callback: JobCallback=default_callback, **kwargs):
        """ Show host config. """
        if not self.verify_acl("view_public:object"):
            msg = denied_msg(self, "view_public:object")
            return callback.error(msg, exception=PermissionDenied)

        lines = []

        if self.verify_acl("view:tokens") \
        or self.verify_acl("add:token") \
        or self.verify_acl("remove:token"):
            token_list = []
            for x_uuid in self.tokens:
                token_oid = backend.get_oid(x_uuid, instance=True)
                # Add UUIDs of orphan tokens.
                if not token_oid:
                    token_list.append(x_uuid)
                    continue
                if not otpme_acl.access_granted(object_id=token_oid,
                                                acl="view_public:object"):
                    continue
                token_path = token_oid.rel_path
                token_list.append(token_path)
            token_list.sort()
        else:
            token_list = [""]

        jotp = ""
        if self.verify_acl("view:jotp"):
            if self.jotp:
                jotp = self.jotp
        lines.append(f'JOTP="{jotp}"')

        jotp_rejoin = ""
        if self.verify_acl("view:jotp_rejoin") \
        or self.verify_acl("enable:jotp_rejoin") \
        or self.verify_acl("disable:jotp_rejoin"):
            jotp_rejoin = str(self.allow_jotp_rejoin)
        lines.append(f'ALLOW_JOTP_REJOIN="{jotp_rejoin}"')

        lotp = ""
        if self.verify_acl("view:lotp"):
            if self.lotp:
                lotp = self.lotp
        lines.append(f'LOTP="{lotp}"')
        lines.append(f'TOKENS="{",".join(token_list)}"')

        if self.verify_acl("view:roles") \
        or self.verify_acl("add:role") \
        or self.verify_acl("remove:role"):
            role_list = []
            for x_uuid in self.roles:
                role_oid = backend.get_oid(x_uuid, instance=True)
                # Add UUIDs of orphan roles.
                if not role_oid:
                    role_list.append(x_uuid)
                    continue
                if not otpme_acl.access_granted(object_id=role_oid,
                                                acl="view_public:object"):
                    continue
                role_name = role_oid.name
                role_list.append(role_name)
            role_list.sort()
        else:
            role_list = []
        lines.append(f'ROLES="{",".join(role_list)}"')

        token_options = {}
        for uuid in self.token_options:
            token = backend.get_object(object_type="token", uuid=uuid)
            if token:
                token_path = token.rel_path
            else:
                token_path = uuid
            token_options[token_path] = self.token_options[uuid]
        lines.append(f'TOKEN_OPTIONS="{token_options}"')

        public_key = ""
        if self.public_key:
            public_key = self.public_key
        lines.append(f'PUBLIC_KEY="{public_key}"')

        lines.append(f'SYNC_BY_LOGIN_TOKEN="{self.sync_by_login_token}"')
        lines.append(f'SYNC_USERS_ENABLED="{self.sync_users_enabled}"')
        if self.verify_acl("view:sync_groups") \
        or self.verify_acl("add:sync_group") \
        or self.verify_acl("remove:sync_group"):
            sync_group_list = []
            for x_uuid in self.sync_groups:
                group_oid = backend.get_oid(x_uuid, instance=True)
                # Add UUIDs of orphan groups.
                if not group_oid:
                    sync_group_list.append(x_uuid)
                    continue
                if not otpme_acl.access_granted(object_id=group_oid,
                                                acl="view_public:object"):
                    continue
                group_name = group_oid.name
                sync_group_list.append(group_name)
            sync_group_list.sort()
        else:
            sync_group_list = [""]
        lines.append(f'SYNC_GROUPS="{",".join(sync_group_list)}"')
        if self.verify_acl("view:sync_roles") \
        or self.verify_acl("add:sync_role") \
        or self.verify_acl("remove:sync_role"):
            sync_role_list = []
            for x_uuid in self.sync_roles:
                role_oid = backend.get_oid(x_uuid, instance=True)
                # Add UUIDs of orphan roles.
                if not role_oid:
                    sync_role_list.append(x_uuid)
                    continue
                if not otpme_acl.access_granted(object_id=role_oid,
                                                acl="view_public:object"):
                    continue
                role_name = role_oid.name
                if role_oid.site != self.site:
                    role_name = f"{role_oid.site}/{role_name}"
                sync_role_list.append(role_name)
            sync_role_list.sort()
        else:
            sync_role_list = [""]
        lines.append(f'SYNC_ROLES="{",".join(sync_role_list)}"')

        return super().show_config(config_lines=lines,
                                    callback=callback, **kwargs)

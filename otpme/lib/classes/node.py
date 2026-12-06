# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
from typing import Union

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import oid
from otpme.lib import cli
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import otpme_acl
from otpme.lib import maintenance
from otpme.lib.audit import audit_log
from otpme.lib.changelog import object_changelog
from otpme.lib.locking import object_lock
from otpme.lib.otpme_acl import check_acls
from otpme.lib.otpme_acl import denied_msg
from otpme.lib.job.callback import JobCallback
from otpme.lib.typing import match_class_typing
from otpme.lib.daemon.scriptd import run_script
from otpme.lib.classes.otpme_host import OTPmeHost
from otpme.lib.classes.otpme_object import name_len_setter
from otpme.lib.protocols.utils import register_commands

from otpme.lib.classes.otpme_host import \
                    get_acls as _get_acls
from otpme.lib.classes.otpme_host import \
                    get_value_acls as _get_value_acls
from otpme.lib.classes.otpme_host import \
                    get_default_acls as _get_default_acls
from otpme.lib.classes.otpme_host import \
                    get_recursive_default_acls as _get_recursive_default_acls

from otpme.lib.exceptions import *

default_callback = config.get_callback()

logger = config.logger

# The vote script a site comes with, from /etc/otpme/scripts/.
VOTE_SCRIPT_NAME = "node_vote_script.sh"

read_acls = []

write_acls =  [
                "limit_logins",
                "unlimit_logins",
            ]

read_value_acls = {
                "view"      : [
                                "vote_script",
                                "roles",
                                "tokens",
                                "dynamic_groups",
                                "logins_limited",
                            ],
                # The other direction: not what this node holds, but
                # who holds this node.
                "find"      : [
                                "shares",
                                "pools",
                            ],
            }

write_value_acls = {
                "add"       : [
                                "dynamic_group",
                            ],
                "remove"       : [
                                "dynamic_group",
                            ],
                "enable"    : [
                                "vote_script",
                            ],
                "disable"   : [
                                "vote_script",
                            ],
                "set"       : [
                                "config",
                            ],
                "edit"      : [
                                "vote_script",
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
                    'job_type'          : 'thread',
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
    'show'   : {
            'default'    : {
                'missing'    : {
                    'method'            : cli.show_getter("node"),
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
                    'method'            : cli.list_getter("node"),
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
                    'method'            : cli.list_getter("node"),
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
                    'oargs'             : ['offline'],
                    'job_type'          : 'process',
                    },
                },
            },
    'disable'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable',
                    'oargs'             : ['offline'],
                    'job_type'          : 'process',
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
    'vote_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_vote_script',
                    'args'              : ['vote_script'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'enable_vote_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_vote_script',
                    'job_type'          : 'thread',
                    },
                },
            },
    'disable_vote_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_vote_script',
                    'job_type'          : 'thread',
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
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_token'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_token',
                    'args'              : ['token_path'],
                    'oargs'             : [ 'keep_sign'],
                    'job_type'          : 'process',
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
                    'job_type'          : 'thread',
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
    'find_pools'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_objects',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'object_type':'pool', 'return_type':'name'},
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
        _write_value__acls = otpme_acl.merge_value_acls(read_value_acls,
                                                        otpme_host_write_value_acls)
        return _read_value_acls, _write_value__acls
    otpme_host_value_acls = _get_value_acls(**kwargs)
    _acls = otpme_acl.merge_value_acls(read_value_acls, write_value_acls)
    _acls = otpme_acl.merge_value_acls(_acls, otpme_host_value_acls)
    return _acls

def get_value_acls(split=False, **kwargs):
    from otpme.lib.extensions import utils
    result = __get_value_acls(split=split, **kwargs)
    config_params = config.get_config_parameters("node")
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
    value_acls = utils.get_value_acls("node")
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
    _acls += config.get_default_acls("node")
    return _acls

def get_recursive_default_acls():
    """ Get all supported object recursive default ACLs """
    otpme_host_recursive_default_acls = _get_recursive_default_acls()
    _acls = otpme_acl.merge_acls(recursive_default_acls,
                                otpme_host_recursive_default_acls)
    _acls += config.get_recursive_default_acls("node")
    return _acls

REGISTER_BEFORE = []
REGISTER_AFTER = ["otpme.lib.classes.unit"]

DEFAULT_UNIT = "nodes"

def cluster_write_procs_setter(value, **kwargs):
    """ Setter for cluster_write_procs. """
    try:
        value = int(value)
    except (TypeError, ValueError):
        msg = _("Number of processes must be an integer.")
        raise ValueError(msg) from None
    if value < 0:
        msg = _("Number of processes cannot be negative.")
        raise ValueError(msg)
    return value

def register():
    register_oid()
    config.register_config_parameter(name="max_node_name_len",
                                    ctype=int,
                                    default_value=64,
                                    setter=name_len_setter,
                                    object_types=['site', 'unit'])
    # How many processes this node uses to write the cluster journal to
    # one of its peers, for objects and for sessions alike. A peer writes
    # an object away before it answers, and one connection carries one
    # object at a time, so a bulk change crosses over at the speed of a
    # single write however many cores either side has. Zero means work it
    # out from the cores. Settable on a unit or the site as well, so a
    # cluster of alike nodes is configured once.
    config.register_config_parameter(name="cluster_write_procs",
                                    ctype=int,
                                    default_value=0,
                                    setter=cluster_write_procs_setter,
                                    object_types=['site', 'unit', 'node'])
    register_hooks()
    register_backend()
    register_object_unit()
    register_sync_settings()
    # A base script: it cannot be deleted, renamed or moved.
    config.register_base_object("script", VOTE_SCRIPT_NAME)
    register_commands("node", commands)
    # Read by the sync, which writes down the key a node is held to
    # (host_key_pins.py), for all nodes in one search. Public, so every
    # view gets it.
    config.register_index_attribute("public_key", sync=True,
                                    object_types=["node"])
    node_types = ["node"]
    # Which node a pool or a share names is registered where it is set,
    # see pool.py and share.py.
    # The script that decides this node's vote. Only the nodes of its
    # own site hold a vote about it.
    config.register_index_attribute("vote_script", sync=[],
                                    object_types=node_types)
    # The system a node runs is not here but in host_inventory, with
    # its packages and its hardware, see there why.
    # Written by OTPmeClientObject, which the client and the host stand
    # behind as well.
    config.register_index_attribute("logins_limited", sync=True,
                                    object_types=node_types)
    # Stamped by every backup run of this node, read by backupd on the
    # node itself. A share is backed up too, see share.py.
    config.register_index_attribute("last_backup", sync=[],
                                    object_types=node_types)
    config.register_recursive_default_acl("site", "+node")
    config.register_default_acl("unit", "+node")
    config.register_recursive_default_acl("unit", "+node")

def register_object_unit():
    """ Register default unit for this object type. """
    config.register_base_object("unit", DEFAULT_UNIT, early=True)
    config.register_default_unit("node", DEFAULT_UNIT)

def register_oid():
    full_oid_schema = [ 'realm', 'site', 'unit', 'name' ]
    # Node names are unique in the realm, see host.py.
    read_oid_schema = [ 'realm', 'name' ]
    # OID regex stuff.
    unit_path_re = oid.object_regex['unit']['path']
    realm_name_re = oid.object_regex['realm']['name']
    site_name_re = oid.object_regex['site']['name']
    unit_name_re = oid.object_regex['unit']['name']
    node_name_re = '([0-9a-z]([0-9a-z_.-]*[0-9a-z]){0,})'
    node_path_re = f'{unit_path_re}[/]{node_name_re}'
    # An OID is not a path, see accessgroup.py. As for hosts, see there.
    #node_oid_re = f'node|{node_path_re}'
    node_oid_re = (f'node[|]{realm_name_re}[/]'
                f'({site_name_re}([/]{unit_name_re})*[/])?{node_name_re}')
    oid.register_oid_schema(object_type="node",
                            full_schema=full_oid_schema,
                            read_schema=read_oid_schema,
                            name_regex=node_name_re,
                            path_regex=node_path_re,
                            oid_regex=node_oid_re)
    rel_path_getter = lambda x: x[2:]
    oid.register_rel_path_getter(object_type="node",
                                getter=rel_path_getter)
def register_hooks():
    config.register_auth_on_action_hook("node", "join")
    config.register_auth_on_action_hook("node", "leave")
    config.register_auth_on_action_hook("node", "add_token")
    config.register_auth_on_action_hook("node", "remove_token")
    config.register_auth_on_action_hook("node", "revoke_cert")
    config.register_auth_on_action_hook("node", "renew_cert")
    config.register_auth_on_action_hook("node", "limit_logins")
    config.register_auth_on_action_hook("node", "unlimit_logins")
    config.register_auth_on_action_hook("node", "change_public_key")
    # Run by OTPmeHost.enable_jotp() etc. and refused by add_hook() as
    # unknown before they were registered.
    config.register_auth_on_action_hook("node", "enable_jotp")
    config.register_auth_on_action_hook("node", "disable_jotp")
    config.register_auth_on_action_hook("node", "enable_lotp")
    config.register_auth_on_action_hook("node", "disable_lotp")
    config.register_auth_on_action_hook("node", "enable_jotp_rejoin")
    config.register_auth_on_action_hook("node", "disable_jotp_rejoin")
    config.register_auth_on_action_hook("node", "gen_jotp")
    config.register_auth_on_action_hook("node", "add_dynamic_group")
    config.register_auth_on_action_hook("node", "remove_dynamic_group")
    config.register_auth_on_action_hook("node", "change_vote_script")
    config.register_auth_on_action_hook("node", "enable_vote_script")
    config.register_auth_on_action_hook("node", "disable_vote_script")
    config.register_auth_on_action_hook("node", "set_config_parameter")

def register_backend():
    """ Register object for the file backend. """
    node_dir_extension = "node"
    def path_getter(node_oid, node_uuid):
        return backend.config_path_getter(node_oid, node_dir_extension)
    def index_rebuild(objects):
        after = [
                'realm',
                'site',
                'unit',
                'group',
                'ca',
                ]
        return backend.rebuild_object_index("node", objects, after)
    # Register object to config.
    # Version 2: the public key is in the index, see
    # OTPmeHost.upgrade_to_2().
    config.register_object_type(object_type="node",
                            version=3,
                            tree_object=True,
                            add_after=["accessgroup"],
                            sync_after=["user", "token"],
                            uniq_name=True,
                            object_cache=1024,
                            cache_region="tree_object",
                            backup_attributes=['realm', 'site', 'name'])
    # Register object to backend.
    class_getter = lambda: Node
    backend.register_object_type(object_type="node",
                                dir_name_extension=node_dir_extension,
                                class_getter=class_getter,
                                index_rebuild_func=index_rebuild,
                                path_getter=path_getter)

def register_sync_settings():
    """ Register sync settings. """
    config.register_object_sync(host_type="node", object_type="node")
    config.register_object_sync(host_type="host", object_type="node")

@match_class_typing
class Node(OTPmeHost):
    """ OTPme node object. """
    commands = commands
    def __init__(
        self,
        object_id: Union[oid.OTPmeOid,None]=None,
        name: Union[str,None]=None,
        path: Union[str,None]=None,
        unit: Union[str,None]=None,
        realm: Union[str,None]=None,
        site: Union[str,None]=None,
        **kwargs,
        ):
        # Set our type (used in parent class)
        self.type = "node"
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
        self.vote_script = None
        self.vote_script_enabled = False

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
                            "DYNAMIC_GROUPS",
                            ]
                        },

                    'node'  : {
                        'untrusted'  : [
                            "SECRET",
                            "ADDRESS",
                            "EXTENSIONS",
                            "OBJECT_CLASSES",
                            "PUBLIC_KEY",
                            "DYNAMIC_GROUPS",
                            # A node reports its inventory too, see
                            # inventory_read_allowed().
                            "CONFIG_PARAMS:allow_inventory",
                            ]
                        },
                    }

    def _get_object_config(self):
        """ Get object config dict. """
        node_config = {
                        'VOTE_SCRIPT'             : {
                                                        'var_name'  : 'vote_script',
                                                        'type'      : 'uuid',
                                                        'required'  : False,
                                                    },
                        'VOTE_SCRIPT_OPTIONS'       : {
                                                        'var_name'  : 'vote_script_options',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },
                        'VOTE_SCRIPT_ENABLED'       : {
                                                        'var_name'  : 'vote_script_enabled',
                                                        'type'      : bool,
                                                        'required'  : False,
                                                    },
                        }

        # Use parent class method to merge node config.
        return OTPmeHost._get_object_config(self, object_config=node_config)

    def get_node_vote(self):
        """ Get node vote. """
        # Do not participate on node voting if disabled.
        if not self.enabled:
            node_vote = 0
            revision_vote = config.get_data_revision()
            node_vote = {'revision':revision_vote, 'vote':node_vote}
            return node_vote

        try:
            node_vote = os.path.getmtime(config.node_sync_time_file)
        except FileNotFoundError:
            # Get node vote (daemon start time).
            node_vote = config.node_vote

        revision_vote = config.get_data_revision()
        node_vote = {'revision':revision_vote, 'vote':node_vote}

        if not self.vote_script_enabled:
            return node_vote

        if not self.vote_script:
            return node_vote

        result = backend.search(object_type="script",
                                attribute="uuid",
                                value=self.vote_script,
                                return_type="instance")
        if not result:
            log_msg = _("Unknown vote script: {vote_script}", log=True)[1]
            log_msg = log_msg.format(vote_script=self.vote_script)
            logger.warning(log_msg)
            return {'revision': revision_vote, 'vote': 1}

        vote_script = result[0]

        # Set auth type idependent values.
        vote_script_parms = {
                'options'           : self.vote_script_options,
                }
        # Run auth script.
        try:
            vote_script_result = run_script(script_type="script",
                                        script_path=vote_script.rel_path,
                                        script_uuid=self.vote_script,
                                        script_parms=vote_script_parms,
                                        user=config.user,
                                        group=config.group)
        except Exception as e:
            log_msg = _("Error running node vote script: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            logger.warning(log_msg)
            return {'revision': revision_vote, 'vote': 1}

        exit_code = vote_script_result[0]
        if exit_code == 0:
            return node_vote

        return {'revision': revision_vote, 'vote': 0}

    @check_acls(['edit:vote_script'])
    @object_lock()
    @audit_log()
    @object_changelog("change vote script {vote_script}")
    def change_vote_script(
        self,
        vote_script: Union[str,None]=None,
        script_options: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change node vote script. """
        if script_options:
            script_options = script_options.split(" ")

        msg = _("Change vote script of node '{node_name}' to '{script}'?: ")
        msg = msg.format(node_name=self.name, script=vote_script)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_vote_script",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        return self.change_script(script_var='vote_script',
                        script_options_var='vote_script_options',
                        script_options=script_options,
                        script=vote_script, callback=callback,
                        **kwargs)

    @check_acls(['enable:vote_script'])
    @object_lock()
    @audit_log()
    @object_changelog("enable vote script")
    def enable_vote_script(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable vote script. """
        if not self.vote_script:
            msg = "No vote script configured."
            return callback.error(msg)
        if self.vote_script_enabled:
            msg = "Vote script already enabled."
            return callback.error(msg)

        msg = _("Enable vote script for node '{node_name}'?: ")
        msg = msg.format(node_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_vote_script",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.vote_script_enabled = True
        return self._cache(callback=callback)

    @check_acls(['disable:vote_script'])
    @object_lock()
    @audit_log()
    @object_changelog("disable vote script")
    def disable_vote_script(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable vote script. """
        if not self.vote_script_enabled:
            msg = "Vote script already disabled."
            return callback.error(msg)

        msg = _("Disable vote script for node '{node_name}'?: ")
        msg = msg.format(node_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_vote_script",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.vote_script_enabled = False
        return self._cache(callback=callback)

    def get_clusterd_conn(self):
        """ Get clusterd connection to this node. """
        from otpme.lib import stuff
        from otpme.lib import connections
        try:
            socket_uri = stuff.get_daemon_socket("clusterd", self.name)
        except Exception as e:
            msg = _("Failed to get clusterd socket: {node}: {error}")
            msg = msg.format(node=self.name, error=e)
            raise OTPmeException(msg) from e
        try:
            clusterd_conn = connections.get("clusterd",
                                            timeout=30,
                                            socket_uri=socket_uri)
        except Exception as e:
            msg = _("Failed to get clusterd connection: {node}: {error}")
            msg = msg.format(node=self.name, error=e)
            raise OTPmeException(msg) from e
        return clusterd_conn

    def start_service_shutdown(self):
        """ Stop node services (e.g. auth) before we disable the node. """
        clusterd_conn = self.get_clusterd_conn()
        try:
            clusterd_conn.start_service_shutdown()
        except Exception as e:
            msg = _("Failed to shutdown node services: {node}: {error}")
            msg = msg.format(node=self.name, error=e)
            raise OTPmeException(msg) from e
        finally:
            clusterd_conn.close()

    def stop_service_shutdown(self):
        """ Start node services again (e.g. on node enable). """
        clusterd_conn = self.get_clusterd_conn()
        try:
            clusterd_conn.stop_service_shutdown()
        except Exception as e:
            msg = _("Failed to start node services: {node}: {error}")
            msg = msg.format(node=self.name, error=e)
            raise OTPmeException(msg) from e
        finally:
            clusterd_conn.close()

    def disable(self, *args, force: bool=False, offline: bool=False,
        self_switch: bool=False,
        callback: JobCallback=default_callback, **kwargs):
        if config.master_node:
            if self.name == config.host_data['name']:
                msg = "Cannot disable master node."
                return callback.error(msg)
        # Make sure the node does not handle any auth request anymore
        # before we disable it. A disabled node refuses our connection
        # anyway (and handles no requests).
        shutdown_started = False
        if not config.use_api and not offline and self._enabled:
            # Ask before we shutdown the node services. Else the node
            # would not handle any request while we wait for the answer.
            msg = _("Disable {type} '{name}'?: ")
            msg = msg.format(type=self.type, name=self.name)
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()
            # The change is confirmed. So no need to ask again.
            force = True
            try:
                self.start_service_shutdown()
            except Exception as e:
                msg = str(e)
                return callback.error(msg)
            shutdown_started = True
        disable_status = None
        try:
            # Also in maintenance, see enable().
            with maintenance.override():
                disable_status = super().disable(*args,
                                                force=force,
                                                callback=callback,
                                                **kwargs)
                disable_status = self.write_switched(disable_status,
                                                    self_switch=self_switch,
                                                    callback=callback)
        finally:
            # Node not disabled (e.g. aborted). So the node has to handle
            # requests again.
            if shutdown_started and not disable_status:
                try:
                    self.stop_service_shutdown()
                except Exception as e:
                    log_msg = _("Failed to start node services: {node}: {error}", log=True)[1]
                    log_msg = log_msg.format(node=self.name, error=e)
                    logger.warning(log_msg)
        return disable_status

    def enable(self, *args, offline: bool=False, self_switch: bool=False,
        callback: JobCallback=default_callback, **kwargs):
        # Nothing is asked of the node itself here. Its services were shut
        # down while it was disabled, and it starts them again on its own:
        # a disabled node asks the master once a second whether it still
        # is, and clears the shutdown as soon as it is not (clusterd,
        # start_node_disabled_check() -> enable_node()).
        #
        # Asking it from here only worked in the moment before the node
        # noticed it was disabled. After that it refuses our clusterd
        # connection -- which is what being disabled means -- and all this
        # produced was a warning on every enable:
        #
        #   Failed to start node services: <node>: Failed to get clusterd
        #   connection: <node>: No cluster serivce on this node.
        #
        # <offline> is taken, so a caller can enable a node the same way
        # it disables one. <self_switch>: see write_switched().
        #
        # Also in maintenance. Disabling a node that cannot be brought up
        # yet, and enabling it once it is, is how a site is taken through
        # "otpme-site upgrade" (a disabled node is not waited for, see
        # Site.get_config_upgrade_blockers()). Refused in maintenance,
        # a node disabled before the update could not come back until
        # the upgrade was through. A node that is enabled behind the code
        # holds up the upgrade again, which is right.
        with maintenance.override():
            enable_status = super().enable(*args, callback=callback, **kwargs)
            return self.write_switched(enable_status,
                                    self_switch=self_switch,
                                    callback=callback)

    def write_switched(self, status, self_switch: bool=False,
        callback: JobCallback=default_callback):
        """ Write the node now, while the maintenance lets us.

        enable() and disable() only cache the object. It is written at
        the end of the job (callback.write_modified_objects()), and that
        is no longer within maintenance.override(). Written here, there
        is nothing left for the end of the job.

        Not <self_switch>: that is the node switching itself (clusterd,
        enable_node()/disable_node()), which writes it on its own and
        without the cluster. It is no member then, and a write to the
        cluster would wait for an answer nobody gives.

        This was asked of <offline>, which is also what "otpme-node
        disable --offline" gives for a node that cannot be reached. That
        one was left to the end of the job and refused in maintenance:
        a node could not be disabled to get the site out of it
        (2026-11-27).
        """
        if self_switch:
            return status
        if not status or not self._modified:
            return status
        if self._write(callback=callback) is False:
            return callback.error()
        return status

    @backend.transaction
    @audit_log()
    @object_changelog("add")
    def add(
        self,
        _caller: str="API",
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add node. """
        # Add object using parent class.
        add_result = super().add(verbose_level=verbose_level,
                                            callback=callback, **kwargs)
        backup_enabled = self.get_config_parameter("backup_enabled")
        if backup_enabled:
            self.set_config_param(parameter='backup_enabled',
                                value=True,
                                callback=callback)
        default_excludes = [
                             'proc',
                             'sys',
                             'snap',
                             'mnt',
                             'tmp',
                             'run',
                             'dev',
                             'var/tmp',
                             'var/run',
                             'otpme',
                             'otpme-mounts',
                            ]
        self.set_config_param(parameter='backup_excludes',
                            value=default_excludes,
                            callback=callback)
        return add_result

    def remove_orphans(
        self,
        extra_ref_lists: Union[list,None]=None,
        **kwargs,
        ):
        """ Remove orphan UUIDs.

        The vote script is the one reference only a node has. A script
        that is gone makes get_node_vote() log an unknown vote script
        and vote 1 at every election, so it is cleared here as well.
        """
        ref_lists = [
                ('vote_script', 'script', None, 'value'),
                ]
        ref_lists += extra_ref_lists or []
        return super().remove_orphans(extra_ref_lists=ref_lists, **kwargs)

    def show_config(self, callback: JobCallback=default_callback, **kwargs):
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

        vote_script = ""
        vote_script_enabled = ""
        if self.verify_acl("view:vote_script"):
            if self.vote_script:
                vote_script = backend.get_oid(self.vote_script, instance=True)
                if vote_script:
                    vote_script = vote_script.rel_path
            vote_script_enabled = self.vote_script_enabled
        lines.append(f'VOTE_SCRIPT="{vote_script}"')
        lines.append(f'VOTE_SCRIPT_ENABLED="{vote_script_enabled}"')

        return super().show_config(
                                config_lines=lines,
                                callback=callback,
                                **kwargs)

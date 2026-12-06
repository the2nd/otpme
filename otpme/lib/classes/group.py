# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
from typing import Union

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import oid
from otpme.lib import cli
from otpme.lib import jwt
from otpme.lib import json
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import otpme_acl
from otpme.lib.audit import audit_log
from otpme.lib.changelog import object_changelog
from otpme.lib.locking import object_lock
from otpme.lib.otpme_acl import check_acls
from otpme.lib.otpme_acl import denied_msg
from otpme.lib.encryption.rsa import RSAKey
from otpme.lib.register import register_module
from otpme.lib.job.callback import JobCallback
from otpme.lib.typing import match_class_typing
from otpme.lib.protocols.utils import register_commands
from otpme.lib.classes.otpme_object import OTPmeObject
from otpme.lib.classes.otpme_object import run_pre_post_add_policies
from otpme.lib.classes.otpme_object import name_len_setter

from otpme.lib.classes.otpme_object import \
    get_acls as _get_acls
from otpme.lib.classes.otpme_object import \
    get_value_acls as _get_value_acls
from otpme.lib.classes.otpme_object import \
    get_default_acls as _get_default_acls
from otpme.lib.classes.otpme_object import \
    get_recursive_default_acls as _get_recursive_default_acls

from otpme.lib.exceptions import *

default_callback = config.get_callback()

logger = config.logger

read_acls = []
write_acls = []

read_value_acls = {
                    "view"      : [
                                "roles",
                                "tokens",
                                "hosts",
                                "sync_users",
                                "default_group_users",
                                ],
                    # The other direction: not what this group holds,
                    # but who holds this group.
                    "find"      : [
                                "scopes",
                                "shares",
                                ],
            }

write_value_acls = {
                    "add"       : [
                                "sync_user",
                                "token",
                                "role",
                                "host",
                                "default_group_user",
                                ],
                    "set"        : [
                                "config",
                                ],
                    "remove"    : [
                                "sync_user",
                                "token",
                                "role",
                                "host",
                                "default_group_user",
                                ],
            }

default_acls = []

recursive_default_acls = []

commands = {
    'add'   : {
            'default'    : {
                'missing'    : {
                    'method'            : 'add',
                    'oargs'             : ['unit', 'ldif_attributes'],
                    'job_type'          : 'process',
                    },
                'exists'    : {
                    'method'            : 'add',
                    'oargs'             : ['unit', 'ldif_attributes'],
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
    'auto_disable'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_auto_disable',
                    'args'              : ['auto_disable'],
                    'job_type'          : 'process',
                    },
                },
            },
    'auto_delete'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_auto_delete',
                    'args'              : ['auto_delete'],
                    'job_type'          : 'process',
                    },
                },
            },
    'show'   : {
            'default'    : {
                'missing'    : {
                    'method'            : cli.show_getter("group"),
                    'args'              : ['realm'],
                    'oargs'              : [
                                        'max_len',
                                        'show_all',
                                        'output_fields',
                                        'max_policies',
                                        'max_roles',
                                        'max_tokens',
                                        'max_hosts',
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
                    'method'            : cli.list_getter("group"),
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
                    'method'            : cli.list_getter("group"),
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
                    'oargs'             : ['sign', 'tags', 'auto_sign', 'auto_remove'],
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_token'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_token',
                    'args'              : ['token_path'],
                    'oargs'             : ['keep_sign'],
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
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_role'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_role',
                    'args'              : ['role_name'],
                    'job_type'          : 'process',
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
    'add_host'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_host',
                    'args'              : ['host_name'],
                    'oargs'             : ['share_notifications', 'persist_mount', 'auto_remove'],
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_host'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_host',
                    'args'              : ['host_name'],
                    'oargs'             : ['share_notifications', 'persist_mount'],
                    'job_type'          : 'process',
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
    'list_default_group_users'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_default_group_users',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'return_type':'name'},
                    'job_type'          : 'thread',
                    },
                },
            },
    'list_roles'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_roles',
                    'job_type'          : 'process',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'return_type':'name', 'skip_disabled':False},
                    },
                },
            },
    'find_scopes'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'find_objects',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'object_type':'scope', 'return_type':'name'},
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
    'list_policies'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_policies',
                    'job_type'          : 'process',
                    'oargs'             : ['return_type', 'policy_types'],
                    'dargs'             : {'return_type':'name', 'ignore_hooks':True},
                    },
                },
            },
    'list_hosts'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_hosts',
                    'oargs'             : ['return_type'],
                    'dargs'             : {'return_type':'name'},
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
    'modify_attribute'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'modify_attribute',
                    'args'              : ['attribute', 'old_value', 'new_value'],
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
    'show_ldif'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_ldif',
                    'oargs'             : ['attributes'],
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

def get_acls(**kwargs):
    return _get_acls(read_acls, write_acls, **kwargs)

def get_value_acls(split=False, **kwargs):
    from otpme.lib.extensions import utils
    result = _get_value_acls(read_value_acls, write_value_acls, split=split, **kwargs)
    config_params = config.get_config_parameters("group")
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
    value_acls = utils.get_value_acls("group")
    for a in value_acls:
        for acl in value_acls[a]:
            add_acls.append(acl)
            read_acls.append(acl)
            edit_acls.append(acl)
            del_acls.append(acl)
    return result

def get_default_acls(**kwargs):
    acls = _get_default_acls(default_acls, **kwargs)
    acls += config.get_default_acls("group")
    return acls

def get_recursive_default_acls(**kwargs):
    acls = _get_recursive_default_acls(recursive_default_acls, **kwargs)
    acls += config.get_recursive_default_acls("group")
    return acls

DEFAULT_UNIT = "groups"

REGISTER_BEFORE = []
REGISTER_AFTER = [
                "otpme.lib.classes.unit",
                ]

def register():
    register_dn()
    register_oid()
    config.register_config_parameter(name="max_group_name_len",
                                    ctype=int,
                                    default_value=64,
                                    setter=name_len_setter,
                                    object_types=['site', 'unit'])
    register_hooks()
    register_backend()
    register_object_unit()
    register_ldap_object()
    register_sync_settings()
    register_commands("group", commands)
    register_module("otpme.lib.classes.token")
    config.register_recursive_default_acl("site", "+group")
    config.register_default_acl("unit", "+group")
    config.register_recursive_default_acl("unit", "+group")

def register_dn():
    """ Register DN attribute. """
    config.register_dn_attribute("group", "cn")

def register_object_unit():
    """ Register default unit for this object type. """
    config.register_default_unit("group", DEFAULT_UNIT)
    config.register_base_object("unit", DEFAULT_UNIT)

def register_oid():
    full_oid_schema = [ 'realm', 'site', 'unit', 'name' ]
    #read_oid_schema = [ 'realm', 'site', 'name' ]
    read_oid_schema = [ 'realm', 'name' ]
    # OID regex stuff.
    unit_path_re = oid.object_regex['unit']['path']
    realm_name_re = oid.object_regex['realm']['name']
    site_name_re = oid.object_regex['site']['name']
    unit_name_re = oid.object_regex['unit']['name']
    group_name_re = '([0-9a-z]([0-9a-z_.-]*[0-9a-z]){0,})'
    group_path_re = f'{unit_path_re}[/]{group_name_re}'
    # An OID is not a path, see accessgroup.py. Our read OID is realm
    # and name alone -- no site either -- so site and unit go into one
    # optional part: "group|<realm>/<name>" or
    # "group|<realm>/<site>/<unit>.../<name>".
    #group_oid_re = f'group|{group_path_re}'
    group_oid_re = (f'group[|]{realm_name_re}[/]'
                    f'({site_name_re}[/]({unit_name_re}[/])+)?{group_name_re}')
    oid.register_oid_schema(object_type="group",
                            full_schema=full_oid_schema,
                            read_schema=read_oid_schema,
                            name_regex=group_name_re,
                            path_regex=group_path_re,
                            oid_regex=group_oid_re)
    rel_path_getter = lambda x: x[2:]
    oid.register_rel_path_getter(object_type="group",
                                getter=rel_path_getter)
def register_hooks():
    config.register_auth_on_action_hook("group", "add_role")
    config.register_auth_on_action_hook("group", "remove_role")
    config.register_auth_on_action_hook("group", "add_token")
    config.register_auth_on_action_hook("group", "remove_token")
    config.register_auth_on_action_hook("group", "add_host")
    config.register_auth_on_action_hook("group", "remove_host")
    config.register_auth_on_action_hook("group", "move")
    config.register_auth_on_action_hook("group", "set_config_parameter")

def register_backend():
    """ Register object for the file backend. """
    group_dir_extension = "group"
    def path_getter(group_oid, group_uuid):
        return backend.config_path_getter(group_oid, group_dir_extension)
    def index_rebuild(objects):
        after = [
                'realm',
                'site',
                'unit',
                ]
        return backend.rebuild_object_index("group", objects, after)
    # Register object to config.
    config.register_object_type(object_type="group",
                            version=3,
                            tree_object=True,
                            add_after=["dictionary"],
                            sync_before=["token", "user"],
                            uniq_name=True,
                            object_cache=1024,
                            cache_region="tree_object",
                            backup_attributes=['realm', 'name'])
    # Register index attributes.
    # Who is in this group. A host works out who may log in from it.
    group_types = ["group"]
    config.register_index_attribute('user', sync=True,
                                    object_types=group_types)
    # Which host is in this group. Asked where the login is answered,
    # which is a node of the site that owns the group.
    config.register_index_attribute('host', sync=[],
                                    object_types=group_types)
    # Whose home directory a host of this group syncs. The role and the
    # host name sync users as well, see there.
    config.register_index_attribute('sync_user', sync=["node:untrusted"],
                                    object_types=group_types)
    # Register object to backend.
    class_getter = lambda: Group
    backend.register_object_type(object_type="group",
                                dir_name_extension=group_dir_extension,
                                class_getter=class_getter,
                                index_rebuild_func=index_rebuild,
                                path_getter=path_getter)

def register_sync_settings():
    """ Register sync settings. """
    config.register_object_sync(host_type="node", object_type="group")
    config.register_object_sync(host_type="host", object_type="group")

def register_ldap_object():
    """ Register LDAP object settings. """
    config.register_ldap_object(object_type="group",
                                default_scope="one",
                                scopes=['one'])

@match_class_typing
class Group(OTPmeObject):
    """ Creates access group object. """
    commands = commands
    def __init__(
        self,
        object_id: Union[oid.OTPmeOid,None]=None,
        name: Union[str,None]=None,
        realm: Union[str,None]=None,
        unit: Union[str,None]=None,
        site: Union[str,None]=None,
        path: Union[str,None]=None,
        **kwargs,
        ):
        # Set our type (used in parent class)
        self.type = "group"

        # Call parent class init.
        super().__init__(object_id=object_id,
                                        realm=realm,
                                        site=site,
                                        unit=unit,
                                        name=name,
                                        path=path,
                                        **kwargs)
        self._acls = get_acls()
        self._value_acls = get_value_acls()
        self._default_acls = get_default_acls()
        self._recursive_default_acls = get_recursive_default_acls()

        self.token_options = {}
        self.token_login_interfaces = {}
        # ACL inheritance is about a move (see get_move_acl_inheritance()),
        # and a group that is moved keeps its ACLs unless it is switched
        # on for it.
        self.acl_inheritance_enabled = False

        self._sync_fields = {
                    'host'  : {
                        'trusted'  : [
                            "EXTENSIONS",
                            "OBJECT_CLASSES",
                            # Only the LDIF is built from them, and a
                            # host has no LDIF, see _base_sync_fields.
                            # nsscache reads memberUid off the index.
                            #"EXTENSION_ATTRIBUTES",
                            "ROLES",
                            "TOKENS",
                            "SYNC_USERS",
                            "DEFAULT_GROUP_USERS",
                            "HOSTS",
                            "NODES",
                            ]
                        },

                    'node'  : {
                        'untrusted'  : [
                            "EXTENSIONS",
                            "OBJECT_CLASSES",
                            "EXTENSION_ATTRIBUTES",
                            "ROLES",
                            "TOKENS",
                            "SYNC_USERS",
                            "DEFAULT_GROUP_USERS",
                            "HOSTS",
                            "NODES",
                            ]
                        },
                    }

    def upgrade_to_2(self, object_config):
        """ Version 2: ACL inheritance is off.

        It says whether a moved group swaps the default ACLs of its old
        unit for those of the new one (see get_move_acl_inheritance()),
        and on is a decision now. It was on for every group, as the
        default and not because anybody said so.
        """
        self.set_config_acl_inheritance_off(object_config)

    def downgrade_to_1(self, object_config):
        """ Off is a value version 1 knows, and means the same there. """
        pass

    def upgrade_to_3(self, object_config):
        """ Version 3: the info has purposes, see upgrade_info_config(). """
        self.upgrade_info_config(object_config)

    def downgrade_to_2(self, object_config):
        """ A peer of version 2 knows no purposes of the info. """
        self.downgrade_info_config(object_config)

    def _get_object_config(self):
        """ Get object config dict """
        object_config = {
                        'SYNC_USERS'                     : {
                                                        'var_name'  : 'sync_users',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'ROLES'                     : {
                                                        'var_name'  : 'roles',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'TOKENS'                    : {
                                                        'var_name'  : 'tokens',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'TOKEN_OPTIONS'             : {
                                                        'var_name'  : 'token_options',
                                                        'type'      : dict,
                                                        'required'  : False,
                                                    },

                        'DEFAULT_GROUP_USERS'       : {
                                                        'var_name'  : 'default_group_users',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'HOSTS'                     : {
                                                        'var_name'  : 'hosts',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },
            }

        return object_config

    def set_variables(self):
        """ Set instance variables. """
        # Set OID.
        self.set_oid()

    def _set_name(self, name: str):
        """ Set object name. """
        # Make sure name is a string and lowercase.
        self.name = str(name).lower()

    @check_acls(['add:default_group_user'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("add default group user {user_uuid}")
    def add_default_group_user(
        self,
        user_uuid: str,
        verbose_level: int=0,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Adds user as its default group. """
        if user_uuid in self.default_group_users:
            msg = _("User already added to group '{group_name}'.")
            msg = msg.format(group_name=self.name)
            return callback.error(msg)
        # Add user to group.
        self.default_group_users.append(user_uuid)
        # Update index.
        self.add_index('user', user_uuid)
        return self._cache(callback=callback)

    @check_acls(['remove:default_group_user'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("remove default group user {user_uuid}")
    def remove_default_group_user(
        self,
        user_uuid: str,
        ignore_missing: bool=False,
        verbose_level: int=0,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Removes a user from groups members list. """
        if user_uuid not in self.default_group_users:
            if ignore_missing:
                return
            msg = _("User not in group '{group_name}'.")
            msg = msg.format(group_name=self.name)
            return callback.error(msg)
        # Remove user from group.
        self.default_group_users.remove(user_uuid)
        # Update index.
        self.del_index('user', user_uuid)
        return self._cache(callback=callback)

    # It had no ACL at all: every user could list them for every group.
    @check_acls(['view:default_group_users'])
    @object_lock()
    def list_default_group_users(
        self,
        return_type: str="name",
        verbose_level: int=0,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ List default group users. """
        exception = None
        if not return_type in [ 'uuid', 'oid', 'name', 'read_oid', 'full_oid']:
            exception = _("Unknown return type: {return_type}")
            exception = exception.format(return_type=return_type)
        if exception:
            if _caller != "API":
                return callback.error(exception)
            else:
                raise Exception(_(exception))
        result = []
        user_uuids = self.default_group_users.copy()
        if user_uuids:
            # Search users (return attribute) via user UUID.
            search_attrs = {}
            result = backend.search(object_type="user",
                                    attribute="uuid",
                                    values=user_uuids,
                                    attributes=search_attrs,
                                    return_type=return_type)
            result.sort()
        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)

        return callback.ok(result)

    @cli.check_rapi_opts()
    @check_acls(acls=['view:hosts'])
    def list_hosts(
        self,
        **kwargs,
        ):
        """ Return list with hosts valid for this group. """
        return self.get_hosts(**kwargs)

    @check_acls(['add:host'])
    @object_lock()
    def add_host(
        self,
        *args,
        host_name: Union[str,None]=None,
        host_uuid: Union[str,None]=None,
        persist_mount: Union[bool,None]=None,
        share_notifications: Union[bool,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Adds a host to this group. """
        affected_shares = backend.search(object_type="share",
                                         attribute="group",
                                         value=self.uuid,
                                         return_type="instance")
        affected_shares = [s for s in affected_shares if s.limit_by_hosts]

        if not host_uuid and host_name:
            host_uuid = self.get_host_uuid(host_name)
        # A host that is in already only gets a new --auto-remove time.
        was_member = host_uuid in self.hosts
        # Try to add host via parent class.
        result = super().add_host(*args, host_name=host_name,
                                host_uuid=host_uuid,
                                callback=callback, **kwargs)

        if not result:
            return result
        if was_member:
            return result

        for share in affected_shares:
            share._notify_share_metadata_change("share_add_host", callback, host_uuid=host_uuid,
                                                persist_mount=persist_mount,
                                                share_notifications=share_notifications)
        return result

    @check_acls(['remove:host'])
    @object_lock()
    def remove_host(
        self,
        *args,
        host_name: Union[str,None]=None,
        host_uuid: Union[str,None]=None,
        persist_mount: Union[bool,None]=None,
        share_notifications: Union[bool,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Removes a host from this group. """
        affected_shares = backend.search(object_type="share",
                                         attribute="group",
                                         value=self.uuid,
                                         return_type="instance")
        affected_shares = [s for s in affected_shares if s.limit_by_hosts]

        if not host_uuid and host_name:
            host_uuid = self.get_host_uuid(host_name)
        # Try to remove host via parent class.
        result = super().remove_host(*args, host_name=host_name,
                                    host_uuid=host_uuid,
                                    callback=callback, **kwargs)

        if not result:
            return result

        for share in affected_shares:
            share._notify_share_metadata_change("share_remove_host", callback, host_uuid=host_uuid,
                                                persist_mount=persist_mount,
                                                share_notifications=share_notifications)
        return result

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

        A group's hosts only count toward a share's
        get_hosts(include_groups=True) result while the group is
        enabled (see share.get_hosts). Enabling the group can
        therefore re-add hosts to the allow-list of every
        limit_by_hosts share that has this group assigned -- users
        on those hosts may now be able to mount. """
        affected_shares = backend.search(object_type="share",
                                         attribute="group",
                                         value=self.uuid,
                                         return_type="instance")
        affected_shares = [s for s in affected_shares if s.limit_by_hosts]

        result = super().enable(*args, callback=callback, **kwargs)
        if not result:
            return result

        for share in affected_shares:
            share._notify_share_metadata_change("share_add_host", callback,
                                                persist_mount=persist_mount,
                                                share_notifications=share_notifications)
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

        share.get_hosts(include_groups=True) skips disabled groups, so
        disabling this group shrinks the allow-list of every
        limit_by_hosts share that has it assigned. Users on those
        hosts lose mount access and need to be told to unmount. """
        affected_shares = backend.search(object_type="share",
                                         attribute="group",
                                         value=self.uuid,
                                         return_type="instance")
        affected_shares = [s for s in affected_shares if s.limit_by_hosts]

        result = super().disable(*args, callback=callback, **kwargs)
        if not result:
            return result

        for share in affected_shares:
            share._notify_share_metadata_change("share_remove_host", callback,
                                                persist_mount=persist_mount,
                                                share_notifications=share_notifications)
        return result

    @object_lock(full_lock=True)
    @backend.transaction
    @object_changelog("rename from {self.name} to {new_name}")
    def rename(
        self,
        new_name: str,
        force: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Rename group. """
        if self.is_special_object():
            msg = _("Cannot rename special group: {group_name}")
            msg = msg.format(group_name=self.name)
            return callback.error(msg)

        if new_name == config.group:
            msg = _("Name is reserved for the system group of OTPme: {name}")
            msg = msg.format(name=new_name)
            return callback.error(msg)

        # A group name is unique in the realm, as add() makes sure.
        # _rename() only looks into the unit of the group.
        result = backend.search(object_type="group",
                                attribute="name",
                                value=new_name,
                                return_type="oid")
        if result:
            msg = _("Group already exists: {group_oid}")
            msg = msg.format(group_oid=result[0])
            return callback.error(msg)

        msg = _("Rename group '{group_name}' to '{new_name}'?: ")
        msg = msg.format(group_name=self.name, new_name=new_name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        # Build new OID.
        new_oid = oid.get(object_type="group",
                        realm=self.realm,
                        site=self.site,
                        unit=self.unit,
                        name=new_name)
        result = self._rename(new_oid, callback=callback, _caller=_caller, **kwargs)
        if result:
            # The new name may be that of a group of the system, see add().
            self.warn_system_group(name=new_name, callback=callback)
        return result

    @object_lock(full_lock=True)
    @backend.transaction
    @run_pre_post_add_policies()
    @audit_log()
    @object_changelog("add")
    def add(
        self,
        ldif_attributes: Union[str,None]=None,
        default_attributes: Union[dict,None]=None,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add a group. """
        # The name of the system group of OTPme resolves to it, so scriptd
        # would run scripts of its members with its rights.
        if self.name == config.group:
            msg = _("Name is reserved for the system group of OTPme: {name}")
            msg = msg.format(name=self.name)
            return callback.error(msg)
        # Check if group exist on any site.
        if default_attributes is None:
            default_attributes = {}
        result = backend.search(object_type="group",
                                attribute="name",
                                value=self.name,
                                return_type="oid")
        if result:
            group_oid = result[0]
            msg = _("Group already exists: {group_oid}")
            msg = msg.format(group_oid=group_oid)
            return callback.error(msg)

        # Run parent class stuff e.g. verify ACLs.
        result = self._prepare_add(callback=callback, **kwargs)
        if result is False:
            return callback.error()

        # Handle given LDIF attributes. One that no default extension
        # has is refused: it used to be dropped without a word.
        if ldif_attributes:
            default_extensions = config.get_default_extensions(self.type)
            for x in ldif_attributes:
                # The value may hold a "=" itself.
                try:
                    attr, value = x.split("=", 1)
                except ValueError:
                    msg = _("Invalid attribute: {attribute}")
                    msg = msg.format(attribute=x)
                    return callback.error(msg)
                attr_ext = None
                for ext in default_extensions:
                    if attr in config.get_ldif_attributes(ext, self.type):
                        attr_ext = ext
                        break
                if attr_ext is None:
                    msg = _("Unknown attribute: {attribute}")
                    msg = msg.format(attribute=attr)
                    return callback.error(msg)
                if attr == "gidNumber":
                    try:
                        value = int(value)
                    except ValueError:
                        msg = _("gidNumber must be a number: {value}")
                        msg = msg.format(value=value)
                        return callback.error(msg)
                if attr_ext not in default_attributes:
                    default_attributes[attr_ext] = {}
                default_attributes[attr_ext][attr] = value

        # Add object using parent class.
        add_result = OTPmeObject.add(self, default_attributes=default_attributes,
                            verbose_level=verbose_level, callback=callback, **kwargs)
        if not add_result:
            return add_result

        # A group of the system (e.g. "staff" on Debian) wins on a host:
        # the nsscache export leaves the OTPme group out there, and its
        # members silently do not get it (id shows nothing). Said here,
        # where the name is chosen. This node is the one asked; a host
        # with other system groups can differ.
        self.warn_system_group(callback=callback)

        return add_result

    def warn_system_group(self, name: Union[str,None]=None,
        callback: JobCallback=default_callback):
        """ Say so when a group of the system has the name of this group. """
        from otpme.lib import nsswitch
        if name is None:
            name = self.name
        try:
            nss_source = nsswitch.group_exists(name, skip_sources=['cache'])
        except Exception as e:
            log_msg = _("Cannot check system groups: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            logger.debug(log_msg)
            return False
        if not nss_source:
            return False
        msg = _("WARNING: A system group '{name}' exists (NSS source '{source}'): hosts that have it keep their own, and members of this group do not get it there.")
        msg = msg.format(name=name, source=nss_source)
        callback.send(msg)
        return True

    # The move ACL is checked here: a move to another site does not get to
    # OTPmeObject.move(), which checks it too, and the other site checks
    # only add:group on its unit.
    @check_acls(acls=['move'])
    def move(self,
        *args,
        _caller: str="API",
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Move group to other unit. """
        if self.is_special_object():
            msg = _("Cannot move special group: {group_name}")
            msg = msg.format(group_name=self.name)
            return callback.error(msg)

        new_unit = kwargs['new_unit']
        cross_site = False
        if new_unit.startswith("/"):
            path_data = oid.resolve_path(new_unit, object_type="group")
            cross_site = path_data['site'] != self.site

        if run_policies:
            # Within the site _move() runs "modify" itself.
            hooks = ["move"]
            if cross_site:
                hooks = ["modify", "move"]
            try:
                for hook in hooks:
                    self.run_policies(hook,
                                    callback=callback,
                                    _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {error}")
                msg = msg.format(error=e)
                return callback.error(msg)

        if cross_site:
            return self.cross_site_move(*args, path=new_unit,
                                        callback=callback,
                                        **kwargs)

        move_result = super().move(*args,
                                run_policies=run_policies,
                                _caller=_caller,
                                callback=callback,
                                **kwargs)
        return move_result

    def cross_site_move(
        self,
        path: str,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Do cross site move of group. """
        if config.use_api:
            msg = _("Cannot do cross-site move in API mode.")
            return callback.error(msg)

        msg = _("Move {object_type} '{object_name}' to unit '{new_unit}'?: ")
        msg = msg.format(object_type=self.type,
                        object_name=self.name,
                        new_unit=path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        path_data = oid.resolve_path(object_path=path,
                                    object_type="unit")
        dst_realm = path_data['realm']
        dst_site = path_data['site']

        object_ids = [(self.oid.full_oid, self.uuid)]
        group_policies = self.get_policies(ignore_hooks=True,
                                        include_disabled=True,
                                        return_type="name")
        for policy_name in group_policies:
            self.remove_policy(policy_name=policy_name,
                                force=True,
                                verify_acls=False)
        self.update_object_config()
        object_config = self.object_config.copy()
        objects = {
                    self.oid.full_oid   : {
                                            'path'          : path,
                                            'object_config' : object_config,
                                            'policies'      : group_policies,
                                        },
                }

        # Get destination site cert to encrypt objects and
        # verify response JWT.
        _dst_site = backend.get_object(object_type="site",
                                        realm=dst_realm,
                                        name=dst_site)
        # Generate encryption key.
        enc_mod = config.get_encryption_module("FERNET")
        enc_key = enc_mod.gen_key()
        # Encrypt objects.
        objects_encrypted = json.encode(objects,
                                    encoding="base64",
                                    encryption=enc_mod,
                                    enc_key=enc_key)

        # Encrypt encryption key with destination site public key.
        try:
            dst_site_public_key = RSAKey(key=_dst_site._cert.public_key())
        except Exception as e:
            msg, log_msg = _("Unable to get public key of site certificate: {dst_site}: {error}", log=True)
            msg = msg.format(dst_site=dst_site, error=e)
            log_msg = log_msg.format(dst_site=dst_site, error=e)
            logger.warning(log_msg)
            return callback.error(msg)
        enc_key_encrypted = dst_site_public_key.encrypt(enc_key, encoding="hex")

        # Load JWT signing key.
        our_site = backend.get_object(uuid=config.site_uuid)
        sign_key = our_site._key
        # Build JWT.
        jwt_data = {
                'src_realm'     : config.realm,
                'src_site'      : config.site,
                'dst_path'      : path,
                'dst_realm'     : dst_realm,
                'dst_site'      : dst_site,
                'object_ids'    : object_ids,
                'enc_key'       : enc_key_encrypted,
                'reason'        : "OBJECT_MOVE",
                }
        # Sign object move data.
        _jwt = jwt.encode(payload=jwt_data, key=sign_key, algorithm='RS256')

        object_data = {
                    'path'          : path,
                    'src_realm'     : config.realm,
                    'src_site'      : config.site,
                    'dst_realm'     : dst_realm,
                    'dst_site'      : dst_site,
                    'objects'       : objects_encrypted,
                    'jwt'           : _jwt,
                    }

        # Actually move objects to other site.
        response = callback.move_objects(object_data)

        status = response['status']
        response_data = response['response']

        if not status:
            msg = _("Object move failed: {response_data}")
            msg = msg.format(response_data=response_data)
            return callback.error(msg)

        # Decode response JWT.
        try:
            jwt_data = jwt.decode(jwt=response_data,
                                key=dst_site_public_key,
                                algorithm='RS256')
        except Exception as e:
            msg, log_msg = _("JWT verification failed: {error}", log=True)
            msg = msg.format(error=e)
            log_msg = log_msg.format(error=e)
            logger.warning(log_msg)
            return callback.error(msg)

        # Make sure we only delete objects if all were written on
        # destination site.
        for x_oid in objects:
            x_oc = objects[x_oid]['object_config']
            x_uuid = x_oc['UUID']
            try:
                y_uuid = jwt_data[x_oid]['uuid']
            except KeyError:
                msg = _("Failed to find object in response: {x_oid}")
                msg = msg.format(x_oid=x_oid)
                return callback.error(msg)
            if x_uuid != y_uuid:
                msg = _("UUID missmatch in response: {x_oid}: {x_uuid} <> {y_uuid}")
                msg = msg.format(x_oid=x_oid, x_uuid=x_uuid, y_uuid=y_uuid)
                return callback.error(msg)

        # Actually delete objects from backend.
        for object_type in reversed(config.object_add_order):
            for x_oid in objects:
                x_oid = oid.get(x_oid)
                if x_oid.object_type != object_type:
                    continue
                try:
                    backend.delete_object(x_oid, update_nsscache=False, cluster=True)
                except UnknownObject:
                    pass
                except Exception as e:
                    msg = _("Failed to delete object on source site: {x_oid}")
                    msg = msg.format(x_oid=x_oid)
                    callback.error(msg)

        return callback.ok()

    @object_lock(full_lock=True)
    @backend.transaction
    def delete(
        self,
        force: bool=False,
        run_policies: bool=True,
        verify_acls: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Delete group. """
        if not self.exists():
            return callback.error(_("Group does not exist."))

        # Get parent object to check ACLs.
        parent_object = self.get_parent_object()
        if verify_acls:
            if not self.verify_acl("delete:object"):
                del_acl = f"delete:{self.type}"
                if not parent_object.verify_acl(del_acl):
                    msg = denied_msg(self, "delete:object",
                                    others=[(parent_object, del_acl)])
                    return callback.error(msg, exception=PermissionDenied)

        if self.is_special_object(return_true_false=True):
            msg = _("Cannot delete special group: {group_name}")
            msg = msg.format(group_name=self.name)
            return callback.error(msg)

        # A group that is still in use is not deleted without -f, and the
        # refusal names what uses it. -f does not ask, so naming them in
        # the question came too late.
        if not force:
            in_use = []
            if self.default_group_users:
                user_list = backend.search(object_type="user",
                                        attribute="uuid",
                                        values=self.default_group_users,
                                        return_type="name")
                msg = _("Group '{group_name}' is the default group of: {user_list}")
                in_use.append(msg.format(group_name=self.name,
                                        user_list=', '.join(sorted(user_list))))
            if self.roles:
                role_list = backend.search(object_type="role",
                                        attribute="uuid",
                                        values=self.roles,
                                        return_type="name")
                msg = _("Group '{group_name}' has member roles: {role_list}")
                in_use.append(msg.format(group_name=self.name,
                                        role_list=', '.join(sorted(role_list))))
            if self.tokens:
                token_list = backend.search(object_type="token",
                                        attribute="uuid",
                                        values=self.tokens,
                                        return_type="rel_path")
                msg = _("Group '{group_name}' has member tokens: {token_list}")
                in_use.append(msg.format(group_name=self.name,
                                        token_list=', '.join(sorted(token_list))))
            if in_use:
                return callback.error("\n".join(in_use))

        if run_policies:
            try:
                self.run_policies("delete", callback=callback, _caller=_caller)
            except Exception as e:
                return callback.error()

        if not self.ask_delete_confirmation(force=force, callback=callback):
            return callback.abort()

        # Delete object using parent class.
        return OTPmeObject.delete(self, verbose_level=verbose_level,
                                    force=force, callback=callback,
                                    **kwargs)

    def remove_orphans(
        self,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        recursive: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Remove orphan UUIDs. """
        extra_ref_lists = [
                ('tokens', 'token', ['token_options']),
                ('roles', 'role', None),
                ('default_group_users', 'user', None),
                ]
        return super().remove_orphans(force=force,
                                    run_policies=run_policies,
                                    verbose_level=verbose_level,
                                    recursive=recursive,
                                    extra_ref_lists=extra_ref_lists,
                                    callback=callback,
                                    _caller=_caller,
                                    **kwargs)

    def show_config(
        self,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Show group config. """
        if not self.verify_acl("view_public:object"):
            msg = denied_msg(self, "view_public:object")
            return callback.error(msg, exception=PermissionDenied)

        lines = []
        if self.verify_acl("view:tokens") \
        or self.verify_acl("add:token") \
        or self.verify_acl("remove:token"):
            token_list = []
            for i in self.tokens:
                token_oid = backend.get_oid(object_type="token",
                                            uuid=i, instance=True)
                # Add UUIDs of orphan tokens.
                if not token_oid:
                    token_list.append(i)
                    continue
                if not otpme_acl.access_granted(object_id=token_oid,
                                                acl="view_public:object"):
                    continue
                token_list.append(token_oid.rel_path)
            token_list.sort()
        else:
            token_list = [""]

        if self.verify_acl("view:roles"):
            role_list = []
            for i in self.roles:
                role_oid = backend.get_oid(object_type="role",
                                        uuid=i, instance=True)
                # Add UUIDs of orphan roles
                if not role_oid:
                    role_list.append(i)
                    continue
                if not otpme_acl.access_granted(object_id=role_oid,
                                                acl="view_public:object"):
                    continue
                role_path = f"{role_oid.rel_path} ({role_oid.site})"
                role_list.append(role_path)
            role_list.sort()
        else:
            role_list = [""]

        if self.verify_acl("view:hosts") \
        or self.verify_acl("add:host") \
        or self.verify_acl("remove:host"):
            host_list = []
            for i in self.hosts:
                host_oid = backend.get_oid(uuid=i,
                                        object_type="host",
                                        instance=True)
                # Add UUIDs of orphan hosts.
                if not host_oid:
                    host_list.append(i)
                    continue
                host_name = host_oid.name
                host_list.append(host_name)
            host_list.sort()
        else:
            host_list = ""

        if self.verify_acl("view:hosts"):
            lines.append(f'NODES="{",".join(host_list)}"')
        else:
            lines.append('NODES=""')

        if self.verify_acl("view:roles"):
            lines.append(f'ROLES="{",".join(role_list)}"')
        else:
            lines.append('ROLES=""')

        if self.verify_acl("view:roles"):
            lines.append(f'TOKENS="{",".join(token_list)}"')
        else:
            lines.append('TOKENS=""')

        token_options = {}
        for uuid in self.token_options:
            token = backend.get_object(object_type="token", uuid=uuid)
            if token:
                token_path = token.rel_path
            else:
                token_path = uuid
            token_options[token_path] = self.token_options[uuid]
        lines.append(f'TOKEN_OPTIONS="{token_options}"')

        return OTPmeObject.show_config(self,
                                    config_lines=lines,
                                    callback=callback,
                                    **kwargs)

    def show(self, **kwargs):
        """ Show group details. """
        #if not self.verify_acl("view_public:object"):
        #    msg = ("Permission denied.")
        #    return callback.error(msg, exception=PermissionDenied)
        return self.show_config(**kwargs)

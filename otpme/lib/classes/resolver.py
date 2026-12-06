# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import datetime
#import importlib
from typing import List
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
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import locking
from otpme.lib.humanize import units
from otpme.lib.audit import audit_log
from otpme.lib.changelog import object_changelog
from otpme.lib.classes.unit import Unit
from otpme.lib.classes.user import User
from otpme.lib.classes.group import Group
from otpme.lib.locking import object_lock
from otpme.lib.otpme_acl import check_acls
from otpme.lib.otpme_acl import denied_msg
from otpme.lib.job.callback import JobCallback
from otpme.lib.typing import match_class_typing
from otpme.lib.protocols.utils import register_commands
from otpme.lib.classes.otpme_object import OTPmeObject
from otpme.lib.classes.otpme_object import name_len_setter
from otpme.lib.classes.otpme_object import run_pre_post_add_policies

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

read_acls =  [
                'get_objects',
            ]

write_acls =  [
                'run',
                # test() asks for it beside "run" and it was in no
                # list, so only an admin could run a resolver in test
                # mode while "run" itself could be given away.
                'test',
            ]

read_value_acls = {
                "view"  : [
                        "resolver_type",
                        "key_attribute",
                        "sync_interval",
                        "deletions",
                        ],
            }

write_value_acls = {
                "set"   : [
                        "config",
                        ],
                "edit"  : [
                        "key_attribute",
                        "sync_interval",
                        ],
                "enable"  : [
                        "deletions",
                        "sync_units",
                        ],
                "disable"  : [
                        "deletions",
                        "sync_units",
                        ],
                "delete"  : [
                        "objects",
                        ],
            }

default_acls = []

recursive_default_acls = []

LOCK_TYPE = "resolver.ldap.sync"

commands = {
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
    'show_config'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_config_parameters',
                    'oargs'             : ['parameter'],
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
                    'method'            : cli.show_getter("resolver"),
                    'oargs'              : [
                                        'max_len',
                                        'show_all',
                                        'output_fields',
                                        'max_policies',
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
                    'job_type'          : 'thread',
                    },
                },
            },
    'list'   : {
            'default'    : {
                'missing'    : {
                    'method'            : cli.list_getter("resolver"),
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
                    'method'            : cli.list_getter("resolver"),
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
    'enable'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable',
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
    'sync_interval'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'set_sync_interval',
                    'args'              : ['sync_interval'],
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
    'run'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'run',
                    'oargs'             : ['object_types'],
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_deletions'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_deletions',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable_deletions'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_deletions',
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_sync_units'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_sync_units',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable_sync_units'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_sync_units',
                    'job_type'          : 'process',
                    },
                },
            },
    'delete_objects'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'delete_objects',
                    'oargs'               : ['object_types'],
                    'job_type'          : 'process',
                    },
                },
            },
    'get_objects'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'get_resolver_objects',
                    'oargs'             : ['object_types'],
                    'job_type'          : 'process',
                    },
                },
            },
    'test'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'test',
                    'oargs'             : ['object_types'],
                    'job_type'          : 'process',
                    },
                },
            },
    'add_acl'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_acl',
                    'cache_update_interval' : 30,
                    'args'              : ['owner_type', 'owner_name', 'acls', 'recursive_acls', 'apply_default_acls'],
                    'oargs'             : ['object_types'],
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
                    'job_type'          : 'process',
                    'oargs'             : ['return_type', 'policy_types'],
                    'dargs'             : {'return_type':'name', 'ignore_hooks':True},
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

def get_read_acl_names():
    """ ACL names that only allow reading a resolver. """
    read_names = list(read_acls)
    read_names += list(read_value_acls)
    read_names += ["view", "view_all", "view_public"]
    return read_names

def get_acls(**kwargs):
    return _get_acls(read_acls, write_acls, **kwargs)

def get_value_acls(split=False, **kwargs):
    result = _get_value_acls(read_value_acls, write_value_acls, split=split, **kwargs)
    config_params = config.get_config_parameters("resolver")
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
    acls += config.get_default_acls("resolver")
    return acls

def get_recursive_default_acls(**kwargs):
    acls = _get_recursive_default_acls(recursive_default_acls, **kwargs)
    acls += config.get_recursive_default_acls("resolver")
    return acls

DEFAULT_UNIT = "resolvers"
REGISTER_BEFORE = []
REGISTER_AFTER = ["otpme.lib.classes.unit"]

def register():
    register_oid()
    config.register_config_parameter(name="max_resolver_name_len",
                                    ctype=int,
                                    default_value=64,
                                    setter=name_len_setter,
                                    object_types=['site', 'unit'])
    # Whether the objects a resolver deletes (run with deletions,
    # delete_objects) go to the trash. See
    # Resolver._add_objects_to_trash().
    config.register_config_parameter(name="add_resolver_objects_to_trash",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=['site', 'unit', 'resolver'])
    register_hooks()
    register_backend()
    register_object_unit()
    register_sync_settings()
    register_commands("resolver", commands)
    # A resolver runs on a node, which is also where it is looked up.
    config.register_index_attribute("resolver_type",
                                    sync=["node:untrusted"],
                                    object_types=["resolver"])
    locking.register_lock_type(LOCK_TYPE, module=__file__)
    config.register_recursive_default_acl("site", "+resolver")
    config.register_default_acl("unit", "+resolver")
    config.register_recursive_default_acl("unit", "+resolver")

def register_hooks():
    config.register_auth_on_action_hook("resolver", "run")
    config.register_auth_on_action_hook("resolver", "test")
    config.register_auth_on_action_hook("resolver", "delete_objects")
    config.register_auth_on_action_hook("resolver", "enable_deletions")
    config.register_auth_on_action_hook("resolver", "disable_deletions")
    config.register_auth_on_action_hook("resolver", "change_key_attribute")
    config.register_auth_on_action_hook("resolver", "set_sync_interval")
    config.register_auth_on_action_hook("resolver", "get_resolver_objects")
    config.register_auth_on_action_hook("resolver", "enable_sync_units")
    config.register_auth_on_action_hook("resolver", "disable_sync_units")
    config.register_auth_on_action_hook("resolver", "show_config_parameters")
    config.register_auth_on_action_hook("resolver", "set_config_parameter")

def register_object_unit():
    """ Register default unit for this object type. """
    config.register_default_unit("resolver", DEFAULT_UNIT)
    config.register_base_object("unit", DEFAULT_UNIT)

def register_oid():
    full_oid_schema = [ 'realm', 'site', 'unit', 'name' ]
    read_oid_schema = [ 'realm', 'site', 'name' ]
    # OID regex stuff.
    unit_path_re = oid.object_regex['unit']['path']
    realm_name_re = oid.object_regex['realm']['name']
    site_name_re = oid.object_regex['site']['name']
    unit_name_re = oid.object_regex['unit']['name']
    resolver_name_re = '([0-9a-z]([0-9a-z_.-]*[0-9a-z]){0,})'
    resolver_path_re = f'{unit_path_re}[/]{resolver_name_re}'
    # An OID is not a path, see accessgroup.py: no leading slash, and
    # the unit part is optional because the read OID has none.
    #resolver_oid_re = f'resolver|{resolver_path_re}'
    resolver_oid_re = (f'resolver[|]{realm_name_re}[/]{site_name_re}'
                    f'([/]{unit_name_re})*[/]{resolver_name_re}')
    oid.register_oid_schema(object_type="resolver",
                            full_schema=full_oid_schema,
                            read_schema=read_oid_schema,
                            name_regex=resolver_name_re,
                            path_regex=resolver_path_re,
                            oid_regex=resolver_oid_re)
    rel_path_getter = lambda x: x[2:]
    oid.register_rel_path_getter(object_type="resolver",
                                getter=rel_path_getter)

def register_backend():
    """ Register object for the file backend. """
    from otpme.lib import resolver
    resolver_dir_extension = "resolver"
    def path_getter(resolver_oid, resolver_uuid):
        return backend.config_path_getter(resolver_oid, resolver_dir_extension)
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
                'token',
                'accessgroup',
                'client',
                'role',
                'policy',
                ]
        return backend.rebuild_object_index("resolver", objects, after)
    # Register object to config.
    config.register_object_type(object_type="resolver",
                            version=2,
                            tree_object=True,
                            uniq_name=True,
                            add_after=["unit", "script"],
                            sync_after=["unit", "script"],
                            object_cache=1024,
                            cache_region="tree_object",
                            backup_attributes=['realm', 'site', 'name'])
    # Register object to backend.
    class_getter = resolver.get_class
    class_getter_args = {'RESOLVER_TYPE' : 'resolver_type'}
    backend.register_object_type(object_type="resolver",
                                dir_name_extension=resolver_dir_extension,
                                class_getter=class_getter,
                                class_getter_args=class_getter_args,
                                index_rebuild_func=index_rebuild,
                                path_getter=path_getter)

def register_sync_settings():
    """ Register sync settings. """
    config.register_object_sync(host_type="node", object_type="resolver")

@match_class_typing
class Resolver(OTPmeObject):
    """ Generic OTPme resolver object. """
    commands = commands
    def __init__(
        self,
        object_id: Union[oid.OTPmeOid, None]=None,
        name: Union[str,None]=None,
        path: Union[str,None]=None,
        realm: Union[str,None]=None,
        site: Union[str,None]=None,
        unit: Union[str,None]=None,
        **kwargs,
        ):
        # Set our type (used in parent class)
        self.type = "resolver"

        # Call parent class init.
        super().__init__(object_id=object_id,
                                        realm=realm,
                                        site=site,
                                        unit=unit,
                                        name=name,
                                        path=path,
                                        **kwargs)
        # The resolver type (e.g. LDAP).
        self.resolver_type = None
        # Object types the resolver is valid for.
        self.object_types = []
        # The attributes this resolver uses to sync objects.
        self.key_attributes = {}
        # Templates the resolver knows.
        self.templates = {}
        # If True we will delete objects that are removed on the resolver site.
        self.sync_deletions = False
        # Sync units=
        self.sync_units = False
        self.sync_interval = 300
        self.track_last_used = True
        # Resolvers should not inherit ACLs by default. Left at None, the
        # object "cannot inherit ACLs": enable_acl_inheritance failed and
        # move never swapped default ACLs.
        self.acl_inheritance_enabled = False
        self._sub_sync_fields = {
                    'host'  : {
                        'trusted'  : [
                            "RESOLVER_TYPE",
                            ]
                        },
                    'node'  : {
                        'untrusted'  : [
                            "RESOLVER_TYPE",
                            ]
                        },
                    }

    def _set_name(self, name: str):
        """ Set object name. """
        # Make sure name is a string and lowercase.
        self.name = name.lower()
        # Set our lock iD used to prevent race condition e.g when delete() is
        # called while we are running.
        self.lock_id = f"resolver_sync_{self.name}"

    def upgrade_to_2(self, object_config):
        """ Version 2: the info has purposes, see upgrade_info_config(). """
        self.upgrade_info_config(object_config)

    def downgrade_to_1(self, object_config):
        """ A peer of version 1 knows no purposes of the info. """
        self.downgrade_info_config(object_config)

    def _get_object_config(self, resolver_config: Union[dict,None]=None):
        """ Get object config dict. """
        resolver_base_config = {
                        'RESOLVER_TYPE'             : {
                                                        'var_name'  : 'resolver_type',
                                                        'type'      : str,
                                                        'required'  : True,
                                                    },
                        'KEY_ATTRIBUTES'            : {
                                                        'var_name'  : 'key_attributes',
                                                        'type'      : dict,
                                                        'required'  : False,
                                                    },
                        'SYNC_DELETIONS'            : {
                                                        'var_name'  : 'sync_deletions',
                                                        'type'      : bool,
                                                        'required'  : True,
                                                    },
                        'SYNC_UNITS'                : {
                                                        'var_name'  : 'sync_units',
                                                        'type'      : bool,
                                                        'required'  : True,
                                                    },
                        'SYNC_INTERVAL'             : {
                                                        'var_name'  : 'sync_interval',
                                                        'type'      : int,
                                                        'required'  : True,
                                                    },
                        }

        object_config = {}
        # Merge resolver config with base resolver config.
        for i in resolver_base_config:
            if i in resolver_config:
                conf = resolver_config[i]
                resolver_config.pop(i)
            else:
                conf = resolver_base_config[i]
                object_config[i] = conf

        for i in resolver_config:
            object_config[i] = resolver_config[i]

        return object_config

    def set_variables(self):
        """ Set instance variables. """
        # Set OID.
        self.set_oid()

    @property
    def last_run(self):
        last_run = self.get_last_used_time()
        return last_run

    @property
    def is_enabled(self):
        result = backend.search(object_type="resolver",
                                attribute="uuid",
                                value=self.uuid,
                                return_attributes=['enabled'])
        enabled = result[0]
        return enabled

    def verify_acl(self, action: str, **kwargs):
        """ Verify ACLs required to allow <action>.

        The objects a resolver creates are trusted, which only holds as
        long as nobody but an admin decides where it points. Creating one
        is admin only (see add()), and so is everything that changes one --
        otherwise repointing an existing resolver at your own server would
        be the cheaper way in. Reading stays delegatable.
        """
        if action.split(":")[0] not in get_read_acl_names():
            if config.auth_token and not config.auth_token.is_admin():
                return False
        return self._verify_acl(action, **kwargs)

    @check_acls(['enable:sync_units'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable sync units")
    def enable_sync_units(
        self,
        run_policies: bool=True,
        force: bool=False,
        callback: JobCallback=default_callback,
        _caller="API",
        **kwargs,
        ):
        """ Create the units the remote DNs name, and the objects in them. """
        if self.sync_units:
            msg = _("Sync of units already enabled.")
            return callback.error(msg)

        msg = _("Enable sync of units for resolver '{resolver_name}'?: ")
        msg = msg.format(resolver_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_sync_units",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)
        self.sync_units = True
        return self._cache(callback=callback)

    @check_acls(['disable:sync_units'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable sync units")
    def disable_sync_units(
        self,
        run_policies: bool=True,
        force: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Put the objects into the default units of their types. """
        if not self.sync_units:
            msg = _("Sync of units already disabled.")
            return callback.error(msg)

        msg = _("Disable sync of units for resolver '{resolver_name}'?: ")
        msg = msg.format(resolver_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_sync_units",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)
        self.sync_units = False
        return self._cache(callback=callback)

    @check_acls(['enable:deletions'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable deletions")
    def enable_deletions(
        self,
        run_policies: bool=True,
        force: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable deletion of objects missing on resolver site. """
        if self.sync_deletions:
            msg = _("Sync of deletions already enabled.")
            return callback.error(msg)

        msg = _("Objects missing on the resolver site then get deleted on the next run. Enable deletions for resolver '{resolver_name}'?: ")
        msg = msg.format(resolver_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_deletions",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)
        self.sync_deletions = True
        return self._cache(callback=callback)

    @check_acls(['disable:deletions'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable deletions")
    def disable_deletions(
        self,
        run_policies: bool=True,
        force: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable deletion of objects missing on resolver site. """
        if not self.sync_deletions:
            msg = _("Sync of deletions already disabled.")
            return callback.error(msg)

        msg = _("Disable deletions for resolver '{resolver_name}'?: ")
        msg = msg.format(resolver_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_deletions",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)
        self.sync_deletions = False
        return self._cache(callback=callback)

    @check_acls(['edit:key_attribute'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change key attribute of {object_type} to {key_attribute}")
    def change_key_attribute(
        self,
        object_type: str,
        key_attribute: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change attribute used to sync objects. """
        if not key_attribute:
            return callback.error(_("Got empty key attribute."))
        if not self._check_object_types([object_type], callback=callback):
            return callback.error()

        msg = _("Set key attribute of {object_type} for resolver '{resolver_name}' to '{key_attribute}'?: ")
        msg = msg.format(object_type=object_type,
                        resolver_name=self.name,
                        key_attribute=key_attribute)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_key_attribute",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)
        self.key_attributes[object_type] = key_attribute
        return self._cache(callback=callback)

    def _check_object_types(self, object_types, callback=default_callback):
        """ Refuse --object-types the resolver does not have. """
        for object_type in object_types or []:
            if object_type in self.object_types:
                continue
            msg = _("Unknown object type: {object_type} (known: {known})")
            msg = msg.format(object_type=object_type,
                            known=", ".join(self.object_types))
            return callback.error(msg)
        return callback.ok()

    @check_acls(['run', 'test'])
    @audit_log()
    def test(
        self,
        object_types: Union[List,None]=None,
        run_policies: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Test the resolver. """
        if not self._check_object_types(object_types, callback=callback):
            return callback.error()
        if run_policies:
            try:
                self.run_policies("test",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)
        # Call child class test().
        exit_status = self._test(verbose_level=verbose_level,
                                        callback=callback)
        # Call sync method with testing enabled.
        sync_status = self.start_sync(test=True,
                                    callback=callback,
                                    object_types=object_types,
                                    verbose_level=verbose_level)
        if exit_status is False or sync_status is False:
            return callback.error(_("There were errors!"))

        return callback.ok(_("All tests successful."))

    # The lock is for the changelog entry: run changes the objects it
    # syncs, not the resolver, so nothing else writes the resolver and the
    # entry was lost. A run by hand writes it now; the runs of hostd pass
    # changelog=False, or the resolver would get an entry and a sync to
    # every host each sync_interval.
    @check_acls(['run'])
    @object_lock(full_lock=True)
    @audit_log()
    @object_changelog("run resolver")
    def run(
        self,
        object_types: Union[List,None]=None,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        daemon_run: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Run the resolver. """
        if not self._check_object_types(object_types, callback=callback):
            return callback.error()
        msg = _("A run adds, changes and (if enabled) deletes objects. Run resolver '{resolver_name}'?: ")
        msg = msg.format(resolver_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("run",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)
        # Set last used time.
        self.update_last_used_time()
        # Call sync method.
        sync_status = self.start_sync(interactive=True,
                                    callback=callback,
                                    daemon_run=daemon_run,
                                    object_types=object_types,
                                    verbose_level=verbose_level)

        if sync_status is False:
            return callback.error()

        # Written for the changelog entry, see above.
        if kwargs.get("changelog", True):
            self._cache(callback=callback)

        return sync_status

    def check_object_resolver(
        self,
        object_id: oid.OTPmeOid,
        interactive: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Make sure we are allowed to handle the object. """
        # Get object resolver.
        result = backend.search(attribute="read_oid",
                                value=object_id.read_oid,
                                return_attributes=['resolver'])
        if not result:
            return False

        resolver_uuid = result[0]

        # If we are already the resolver everything is okay.
        if resolver_uuid == self.uuid:
            return True

        # We are not allowed to handle objects without resolver.
        if not resolver_uuid:
            return False

        x_resolver = backend.get_object(object_type="resolver",
                                        uuid=resolver_uuid)
        if not x_resolver:
            msg, log_msg = _("Adopting {object_type} from orphan resolver: {name}", log=True)
            msg = msg.format(object_type=object_id.object_type, name=object_id.name)
            log_msg = log_msg.format(object_type=object_id.object_type, name=object_id.name)
            logger.info(log_msg)
            if interactive:
                callback.send(msg)
            return "adopt"

        msg, log_msg = _("Cannot import {object_type} added by other resolver: {object_id}: {resolver_name}", log=True)
        msg = msg.format(object_type=object_id.object_type, object_id=object_id, resolver_name=x_resolver.name)
        log_msg = log_msg.format(object_type=object_id.object_type, object_id=object_id, resolver_name=x_resolver.name)
        logger.critical(log_msg)
        if interactive:
            callback.send(msg)

        return False

    def start_sync(
        self,
        object_types: Union[List,None]=None,
        test: bool=False,
        interactive: Union[bool,None]=None,
        daemon_run: bool=False,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        ):
        """ Start import of objects from this resolver. """
        # Handle locking.
        try:
            sync_lock = locking.acquire_lock(LOCK_TYPE, self.lock_id, timeout=0)
        except LockWaitTimeout:
            return callback.error(_("This resolver is already running."))

        if test:
            if interactive is None:
                interactive = True
        else:
            if interactive is None:
                interactive = False

        # Used to return the sync status.
        sync_status = True

        # Get object via child class.
        try:
            result = self.fetch_objects(object_types=object_types,
                                        callback=callback)
        except Exception as e:
            msg, log_msg = _("Failed to fetch objects with resolver: {name}: {error}", log=True)
            msg = msg.format(name=self.name, error=e)
            log_msg = log_msg.format(name=self.name, error=e)
            logger.warning(log_msg)
            sync_lock.release_lock()
            return callback.error(msg)

        log_msg = _("Processing objects...", log=True)[1]
        callback.send(log_msg)
        logger.info(log_msg)

        # Count objects we got.
        all_objects = []
        all_remote_objects = {}
        all_local_objects = {}
        for object_type in self.object_types:
            if daemon_run:
                if not self.is_enabled:
                    break
                if not config.cluster_status:
                    break
                if config.master_failover:
                    break
                if not config.master_node:
                    break
            if object_type not in result:
                continue
            if not object_type in all_remote_objects:
                all_remote_objects[object_type] = []
            for x in result[object_type]:
                all_objects.append(x)
                all_remote_objects[object_type].append(x)

            if not self.sync_deletions:
                continue

            # As OIDs: a unit cannot be found by its name alone.
            x_result = self.get_resolver_objects(object_types=[object_type],
                                                return_type="oid")
            for x_type in x_result:
                if not x_type in all_local_objects:
                    all_local_objects[x_type] = []
                for x in x_result[x_type]:
                    all_local_objects[x_type].append(x)

        added_objects = []
        failed_objects = []
        updated_objects = []
        removed_objects = []
        skipped_objects = []
        unchanged_objects = []
        for object_type in self.object_types:
            if daemon_run:
                if not self.is_enabled:
                    break
                if not config.cluster_status:
                    break
                if config.master_failover:
                    break
                if not config.master_node:
                    break
            if object_type not in result:
                continue
            object_failed = False
            # Get attribute that will be mapped to the objects name.
            name_attribute = self.attribute_mappings[object_type]['name']
            # Get UUID attribute.
            try:
                uuid_attribute = self.attribute_mappings[object_type]['uuid']
            except Exception:
                uuid_attribute = None
            try:
                uid_number_attribute = self.attribute_mappings[object_type]['uidNumber']
            except Exception:
                uid_number_attribute = None
            try:
                gid_number_attribute = self.attribute_mappings[object_type]['gidNumber']
            except Exception:
                gid_number_attribute = None
            try:
                login_shell_attribute = self.attribute_mappings[object_type]['loginShell']
            except Exception:
                login_shell_attribute = None

            attr_map_rev = {}
            for dst_attr in self.attribute_mappings[object_type]:
                src_attr = self.attribute_mappings[object_type][dst_attr]
                if src_attr == uid_number_attribute:
                    continue
                if src_attr == gid_number_attribute:
                    continue
                if src_attr == uuid_attribute:
                    continue
                if src_attr == name_attribute:
                    continue
                attr_map_rev[src_attr] = dst_attr

            class AddObject(object):
                def __init__(self, name, path, object_type, attributes):
                    self.name = name
                    self.path = path
                    self.attributes = attributes
                    self.object_type = object_type

                def __str__(self):
                    return self.name

                def __repr__(self):
                    if self.object_type == "unit":
                        return len(self.path)
                    return self.name

                def __hash__(self):
                    return hash(self.__str__())

                def __eq__(self, other):
                    return self.path == other.path

                def __ne__(self, other):
                    return self.path != other.path

                def __lt__(self, other):
                    return self.__repr__() < other.__repr__()

                def __gt__(self, other):
                    return self.__repr__() > other.__repr__()

            add_order = []
            for x in result[object_type]:
                x_attributes = result[object_type][x]
                x_path = x_attributes.pop('object_path')
                add_object = AddObject(name=x,
                                    path=x_path,
                                    object_type=object_type,
                                    attributes=x_attributes)
                add_order.append(add_object)

            for x in sorted(add_order):
                if daemon_run:
                    if not self.is_enabled:
                        break
                    if not config.cluster_status:
                        break
                    if config.master_failover:
                        break
                    if not config.master_node:
                        break
                x_object = None
                x_name = x.name
                x_path = x.path
                x_attributes = x.attributes
                x_path = "/".join(x_path)
                x_path = f"/{self.realm}/{self.site}/{x_path}"
                x_resolver_key = x_attributes[self.key_attributes[object_type]]
                # Build checksum
                checksum_vals = []
                for a in sorted(x_attributes):
                    vals = x_attributes[a]
                    vals = sorted(vals)
                    checksum_vals.append(f"{a}:{','.join(vals)}")
                x_resolver_checksum = stuff.gen_md5("\n".join(checksum_vals))

                # Get object name.
                if not name_attribute in x_attributes:
                    msg, log_msg = _("Got no name attribute: {x_name}: {name_attribute}", log=True)
                    msg = msg.format(x_name=x_name, name_attribute=name_attribute)
                    log_msg = log_msg.format(x_name=x_name, name_attribute=name_attribute)
                    logger.warning(log_msg)
                    if interactive:
                        callback.error(msg)
                    failed_objects.append(x_name)
                    sync_status = False
                    object_failed = True
                    continue

                # Get UUID value.
                x_uuid = None
                if uuid_attribute:
                    x_uuid = x_attributes[uuid_attribute]
                    x_attributes.pop(uuid_attribute)

                # Get uidNumber value.
                x_uid_number = None
                x_login_shell = None
                if object_type == "user":
                    if uid_number_attribute:
                        x_uid_number = x_attributes.pop(uid_number_attribute)
                        if isinstance(x_uid_number, list):
                            if len(x_uid_number) > 1:
                                msg, log_msg = _("Got multiple values for uidNumber: {x_name}: {uid_numbers}", log=True)
                                msg = msg.format(x_name=x_name, uid_numbers=','.join(x_uid_number))
                                log_msg = log_msg.format(x_name=x_name, uid_numbers=','.join(x_uid_number))
                                logger.warning(log_msg)
                                if interactive:
                                    callback.error(msg)
                                failed_objects.append(x_name)
                                sync_status = False
                                object_failed = True
                                continue
                            x_uid_number = x_uid_number[0]
                        x_uid_number = int(x_uid_number)
                    if login_shell_attribute:
                        x_login_shell = x_attributes[login_shell_attribute]
                        if isinstance(x_login_shell, list):
                            if len(x_login_shell) > 1:
                                msg, log_msg = _("Got multiple values for loginShell: {x_name}: {login_shells}", log=True)
                                msg = msg.format(x_name=x_name, login_shells=','.join(x_login_shell))
                                log_msg = log_msg.format(x_name=x_name, login_shells=','.join(x_login_shell))
                                logger.warning(log_msg)
                                if interactive:
                                    callback.error(msg)
                                failed_objects.append(x_name)
                                sync_status = False
                                object_failed = True
                                continue
                            x_login_shell = x_login_shell[0]
                # Get gidNumber value.
                if object_type == "group":
                    x_gid_number = None
                    if gid_number_attribute:
                        x_gid_number = x_attributes.pop(gid_number_attribute)
                        if isinstance(x_gid_number, list):
                            if len(x_gid_number) > 1:
                                msg, log_msg = _("Got multiple values for gidNumber: {x_name}: {gid_numbers}", log=True)
                                msg = msg.format(x_name=x_name, gid_numbers=','.join(x_gid_number))
                                log_msg = log_msg.format(x_name=x_name, gid_numbers=','.join(x_gid_number))
                                logger.warning(log_msg)
                                if interactive:
                                    callback.error(msg)
                                failed_objects.append(x_name)
                                sync_status = False
                                object_failed = True
                                continue
                            x_gid_number = x_gid_number[0]
                        x_gid_number = int(x_gid_number)

                # Check if the object already exists.
                x_result = backend.search(attribute="resolver_key",
                                        value=x_resolver_key,
                                        return_type="oid")
                add_object = False
                update_object = False
                if x_result:
                    x_oid = x_result[0]
                    # Check if we are allowed to handle the object.
                    resolver_valid = self.check_object_resolver(x_oid,
                                                    interactive=interactive,
                                                    callback=callback)
                    if not resolver_valid:
                        log_msg = _("Skipping object: {x_oid}", log=True)[1]
                        log_msg = log_msg.format(x_oid=x_oid)
                        logger.info(log_msg)
                        skipped_objects.append(x_oid)
                        continue

                    if resolver_valid == "adopt":
                        update_object = True

                    if not update_object:
                        checksum_result = backend.search(attribute="read_oid",
                                    value=x_oid.read_oid,
                                    return_attributes=['resolver_checksum'])
                        if not checksum_result:
                            continue

                        x_checksum = checksum_result[0]

                        # Skip unchanged objects.
                        if x_checksum == x_resolver_checksum:
                            unchanged_objects.append(x_oid)
                            continue

                    # Get object.
                    x_object = backend.get_object(object_id=x_oid)
                    update_object = True

                else:
                    if object_type == "user":
                        object_class = User
                    elif object_type == "group":
                        object_class = Group
                    elif object_type == "unit":
                        object_class = Unit
                    else:
                        failed_objects.append(x_name)
                        sync_status = False
                        object_failed = True
                        msg, log_msg = _("Got unsupported object from resolver: {object_type}: {x_name}", log=True)
                        msg = msg.format(object_type=object_type, x_name=x_name)
                        log_msg = log_msg.format(object_type=object_type, x_name=x_name)
                        logger.critical(log_msg)
                        if interactive:
                            callback.error(msg)
                        continue

                    if test:
                        if self.sync_units and object_type != "unit":
                            if object_types and "unit" not in object_types:
                                unit_path = "/".join(x_path.split("/")[3:-1])
                                unit = backend.get_object(object_type="unit",
                                                        rel_path=unit_path,
                                                        realm=self.realm,
                                                        site=self.site)
                                if not unit:
                                    msg = _("Would not add object: Unit missing: {x_name}")
                                    msg = msg.format(x_name=x_name)
                                    callback.send(msg)
                                    continue

                    # Try to create object instance.
                    if test:
                        x_path = None

                    if not self.sync_units:
                        x_path = None

                    try:
                        x_object = object_class(name=x_name,
                                                path=x_path,
                                                site=config.site,
                                                realm=config.realm)
                    except Exception as e:
                        failed_objects.append(x_name)
                        sync_status = False
                        object_failed = True
                        msg, log_msg = _("Unable to import {object_type}: {x_name}: {error}", log=True)
                        msg = msg.format(object_type=object_type, x_name=x_name, error=e)
                        log_msg = log_msg.format(object_type=object_type, x_name=x_name, error=e)
                        logger.critical(log_msg)
                        if interactive:
                            callback.error(msg)
                        continue

                    if x_object.exists():
                        resolver_valid = self.check_object_resolver(x_object.oid,
                                                                    interactive=interactive,
                                                                    callback=callback)
                        if not resolver_valid:
                            skipped_objects.append(x_object.oid)
                            continue
                        if resolver_valid != "adopt":
                            skipped_objects.append(x_object.oid)
                            continue
                        update_object = True
                    else:
                        if x_uuid:
                            for t in config.tree_object_types:
                                u_object = backend.get_object(object_type=t,
                                                                uuid=x_uuid)
                                if u_object:
                                    failed_objects.append(x_name)
                                    sync_status = False
                                    object_failed = True
                                    msg, log_msg = _("UUID conflict: {x_name} <> {oid}: {x_uuid}", log=True)
                                    msg = msg.format(x_name=x_name, oid=u_object.oid, x_uuid=x_uuid)
                                    log_msg = log_msg.format(x_name=x_name, oid=u_object.oid, x_uuid=x_uuid)
                                    logger.critical(log_msg)
                                    if interactive:
                                        callback.error(msg)
                                    continue
                        add_object = True

                    if add_object:
                        added_objects.append(x_object.oid)
                        if test:
                            msg, log_msg = _("Would add {object_type}: {x_name} ({added_count}/{total_count})", log=True)
                            msg = msg.format(object_type=object_type, x_name=x_name, added_count=len(added_objects), total_count=len(all_objects))
                            log_msg = log_msg.format(object_type=object_type, x_name=x_name, added_count=len(added_objects), total_count=len(all_objects))
                        else:
                            msg, log_msg = _("Adding {object_type}: {x_name} ({added_count}/{total_count})", log=True)
                            msg = msg.format(object_type=object_type, x_name=x_name, added_count=len(added_objects), total_count=len(all_objects))
                            log_msg = log_msg.format(object_type=object_type, x_name=x_name, added_count=len(added_objects), total_count=len(all_objects))
                        logger.info(log_msg)
                        if interactive:
                            callback.send(msg)
                        group = None
                        if object_type == "user":
                            try:
                                group = x_attributes.pop('object_group')
                            except KeyError:
                                group = None
                        # Try to add object.
                        if not test:
                            # Add default attributes.
                            base_attributes = {}
                            posix_attributes = {}
                            if object_type == "user":
                                if x_uid_number:
                                    posix_attributes['uidNumber'] = x_uid_number
                                if x_login_shell:
                                    posix_attributes['loginShell'] = x_login_shell
                            if object_type == "group":
                                if x_gid_number:
                                    posix_attributes['gidNumber'] = x_gid_number
                            default_attributes = {
                                                'base' : base_attributes,
                                                'posix': posix_attributes,
                                                }
                            try:
                                add_result = x_object.add(uuid=x_uuid,
                                        group=group,
                                        no_token_infos=True,
                                        extensions=['posix'],
                                        resolver=self.uuid,
                                        creator=self.uuid,
                                        verify_acls=False,
                                        default_attributes=default_attributes,
                                        callback=callback)
                            except Exception as e:
                                config.raise_exception()
                                failed_objects.append(x_name)
                                sync_status = False
                                object_failed = True
                                msg, log_msg = _("Unable to add {object_type}: {x_name}: {error}", log=True)
                                msg = msg.format(object_type=object_type, x_name=x_name, error=e)
                                log_msg = log_msg.format(object_type=object_type, x_name=x_name, error=e)
                                logger.critical(log_msg)
                                if interactive:
                                    callback.error(msg)
                                continue
                            # A refusal comes as callback.error(), which
                            # has told why already, not as an exception.
                            # Taken as added it went on to its attributes
                            # and counted as a success.
                            if not add_result:
                                failed_objects.append(x_name)
                                sync_status = False
                                object_failed = True
                                msg, log_msg = _("Unable to add {object_type}: {x_name}", log=True)
                                msg = msg.format(object_type=object_type, x_name=x_name)
                                log_msg = log_msg.format(object_type=object_type, x_name=x_name)
                                logger.critical(log_msg)
                                if interactive:
                                    callback.error(msg)
                                continue
                    else:
                        if not test:
                            x_object._write()

                    # Write modified objects (e.g. groups)
                    callback.write_modified_objects()
                    # Release cached locks.
                    callback.release_cache_locks()

                    # Skip unchanged objects.
                    if not update_object:
                        if x_object.resolver_checksum == x_resolver_checksum:
                            unchanged_objects.append(x_object.oid)
                            continue

                if update_object:
                    if test:
                        msg, log_msg = _("Would update {object_type}: {name} ({updated_count}/{total_count})", log=True)
                        msg = msg.format(object_type=object_type, name=x_object.name, updated_count=len(updated_objects)+1, total_count=len(all_objects))
                        log_msg = log_msg.format(object_type=object_type, name=x_object.name, updated_count=len(updated_objects)+1, total_count=len(all_objects))
                    else:
                        msg, log_msg = _("Updating {object_type}: {name} ({updated_count}/{total_count})", log=True)
                        msg = msg.format(object_type=object_type, name=x_object.name, updated_count=len(updated_objects)+1, total_count=len(all_objects))
                        log_msg = log_msg.format(object_type=object_type, name=x_object.name, updated_count=len(updated_objects)+1, total_count=len(all_objects))
                    if interactive:
                        callback.send(msg)
                    else:
                        logger.info(log_msg)

                    # Make sure the object references to us (e.g. after adoption)
                    if not test:
                        adopted = False
                        if x_object.resolver != self.uuid:
                            x_object.set_resolver(self.uuid)
                            adopted = False
                        if x_object.resolver_key != x_resolver_key:
                            x_object.set_resolver_key(x_resolver_key)
                            adopted = False
                        if adopted:
                            try:
                                x_object._write()
                            except Exception as e:
                                sync_status = False
                                object_failed = True
                                failed_objects.append(x_object.oid)
                                msg, log_msg = _("Failed to update {object_type} resolver: {name}: {error}", log=True)
                                msg = msg.format(object_type=object_type, name=x_object.name, error=e)
                                log_msg = log_msg.format(object_type=object_type, name=x_object.name, error=e)
                                logger.critical(log_msg)
                                if interactive:
                                    callback.error(msg)
                                continue

                    # Check if we have to rename the object.
                    if x_object.name != x_name:
                        if test:
                            msg, log_msg = _("Would rename {object_type}: {old_name} -> {new_name}", log=True)
                            msg = msg.format(object_type=object_type, old_name=x_object.name, new_name=x_name)
                            log_msg = log_msg.format(object_type=object_type, old_name=x_object.name, new_name=x_name)
                        else:
                            msg, log_msg = _("Renaming {object_type}: {old_name} -> {new_name}", log=True)
                            msg = msg.format(object_type=object_type, old_name=x_object.name, new_name=x_name)
                            log_msg = log_msg.format(object_type=object_type, old_name=x_object.name, new_name=x_name)
                        if interactive:
                            callback.send(msg)
                        else:
                            logger.info(log_msg)

                        if not test:
                            # Try to rename object.
                            try:
                                x_object.rename(new_name=x_name,
                                                force=True,
                                                verify_acls=False)
                            except Exception as e:
                                sync_status = False
                                object_failed = True
                                failed_objects.append(x_object.oid)
                                msg, log_msg = _("Failed to rename {object_type}: {name}: {error}", log=True)
                                msg = msg.format(object_type=object_type, name=x_object.name, error=e)
                                log_msg = log_msg.format(object_type=object_type, name=x_object.name, error=e)
                                logger.critical(log_msg)
                                if interactive:
                                    callback.error(msg)
                                continue

                # Add/Update object attributes.
                del_attrs = []
                for a in attr_map_rev:
                    nv = x_attributes[a]
                    if not isinstance(nv, list):
                        nv = [nv]

                    # Handle removed attributes.
                    if a not in x_attributes:
                        del_attrs.append(a)
                        continue
                    if not nv:
                        del_attrs.append(a)

                    try:
                        oa = attr_map_rev[a]
                    except Exception:
                        # Skip attributes without mapping.
                        continue

                    get_current_values = True
                    if test and add_object:
                        cv = []
                        get_current_values = False

                    if get_current_values:
                        try:
                            cv = x_object.get_attribute(oa)
                        except Exception as e:
                            sync_status = False
                            object_failed = True
                            msg, log_msg = _("Unable to handle attribute: {oa}: {error}", log=True)
                            msg = msg.format(oa=oa, error=e)
                            log_msg = log_msg.format(oa=oa, error=e)
                            logger.warning(log_msg)
                            if interactive:
                                callback.error(msg)
                            continue

                    add_values = []
                    del_values = []
                    for xv in nv:
                        if xv in cv:
                            continue
                        add_values.append(xv)

                    for xv in cv:
                        if xv in nv:
                            continue
                        del_values.append(xv)

                    # We first add new attributes to be able to remove a
                    # mandatory attribute afterwards.
                    for av in add_values:
                        if test:
                            msg, log_msg = _("Would add attribute: {oa}: {av}", log=True)
                            msg = msg.format(oa=oa, av=av)
                            log_msg = log_msg.format(oa=oa, av=av)
                        else:
                            msg, log_msg = _("Adding attribute: {oa}: {av}", log=True)
                            msg = msg.format(oa=oa, av=av)
                            log_msg = log_msg.format(oa=oa, av=av)
                            if oa in self.id_attributes:
                                av = int(av)
                        if interactive:
                            if verbose_level > 1:
                                callback.send(msg)
                        else:
                            logger.info(log_msg)

                        if not test:
                            try:
                                # A resolver is a trusted source and imports
                                # accounts with the IDs they already have,
                                # so the ID range does not apply here.
                                x_object.add_attribute(attribute=oa,
                                                        value=av,
                                                        force=True,
                                                        verify_acls=False,
                                                        verify_id_range=False)
                            except Exception as e:
                                sync_status = False
                                object_failed = True
                                msg, log_msg = _("Unable to add attribute: {a}: {error}", log=True)
                                msg = msg.format(a=a, error=e)
                                log_msg = log_msg.format(a=a, error=e)
                                logger.warning(log_msg)
                                if interactive:
                                    callback.error(msg)
                                continue

                    # Single values attribute need no deletion.
                    single_val = config.ldap_attribute_types[oa].single_value
                    if single_val:
                        continue

                    for dv in del_values:
                        if test:
                            msg, log_msg = _("Would remove attribute: {oa}: {dv}", log=True)
                            msg = msg.format(oa=oa, dv=dv)
                            log_msg = log_msg.format(oa=oa, dv=dv)
                        else:
                            msg, log_msg = _("Removing attribute: {oa}: {dv}", log=True)
                            msg = msg.format(oa=oa, dv=dv)
                            log_msg = log_msg.format(oa=oa, dv=dv)
                        if interactive:
                            if verbose_level > 1:
                                callback.send(msg)
                        else:
                            logger.info(log_msg)

                        if not test:
                            try:
                                x_object.del_attribute(attribute=oa,
                                                        value=dv,
                                                        force=True,
                                                        verify_acls=False)
                            except MandatoryAttribute as e:
                                pass
                            except Exception as e:
                                sync_status = False
                                object_failed = True
                                msg, log_msg = _("Unable to delete attribute: {oid}: {a}: {error}", log=True)
                                msg = msg.format(oid=x_object.oid, a=a, error=e)
                                log_msg = log_msg.format(oid=x_object.oid, a=a, error=e)
                                logger.warning(log_msg)
                                if interactive:
                                    callback.error(msg)
                                continue

                for a in del_attrs:
                    if a not in x_object.ldif_attributes:
                        continue
                    if test:
                        msg, log_msg = _("Would remove attribute: {a}", log=True)
                        msg = msg.format(a=a)
                        log_msg = log_msg.format(a=a)
                    else:
                        msg, log_msg = _("Removing attribute: {a}", log=True)
                        msg = msg.format(a=a)
                        log_msg = log_msg.format(a=a)
                    if interactive:
                        if verbose_level > 1:
                            callback.send(msg)
                    else:
                        logger.info(log_msg)
                    if not test:
                        try:
                            x_object.del_attribute(attribute=a,
                                                force=True,
                                                verify_acls=False)
                        except MandatoryAttribute as e:
                            pass
                        except Exception as e:
                            sync_status = False
                            object_failed = True
                            msg, log_msg = _("Unable to delete attribute: {oid}: {a}: {error}", log=True)
                            msg = msg.format(oid=x_object.oid, a=a, error=e)
                            log_msg = log_msg.format(oid=x_object.oid, a=a, error=e)
                            logger.warning(log_msg)
                            if interactive:
                                callback.error(msg)
                            continue

                if test:
                    continue

                if object_failed:
                    failed_objects.append(x_name)
                    continue

                if update_object:
                    updated_objects.append(x_object.oid)

                log_msg = _("Updating resolver checksum: {x_object.oid}", log=True)[1]
                logger.debug(log_msg)
                x_object.set_resolver_key(x_resolver_key)
                x_object.set_resolver_checksum(x_resolver_checksum)
                x_object._write()

        # Delete orphan objects.
        add_to_trash = self._add_objects_to_trash()
        for object_type in all_local_objects:
            for x_oid in all_local_objects[object_type]:
                if daemon_run:
                    if not self.is_enabled:
                        break
                    if not config.cluster_status:
                        break
                    if config.master_failover:
                        break
                    if not config.master_node:
                        break
                if x_oid.name in all_remote_objects[object_type]:
                    continue

                if test:
                    msg, log_msg = _("Would remove {object_type}: {x_oid}", log=True)
                    msg = msg.format(object_type=object_type, x_oid=x_oid)
                    log_msg = log_msg.format(object_type=object_type, x_oid=x_oid)
                else:
                    msg, log_msg = _("Removing {object_type}: {x_oid}", log=True)
                    msg = msg.format(object_type=object_type, x_oid=x_oid)
                    log_msg = log_msg.format(object_type=object_type, x_oid=x_oid)

                logger.info(log_msg)

                if interactive:
                    callback.send(msg)

                if test:
                    continue

                # Try to remove object.
                deleted_by = f"resolver:{self.name}"
                x_object = backend.get_object(object_id=x_oid)
                # Gone since the search, e.g. deleted with its unit.
                if not x_object:
                    continue
                try:
                    x_object.delete(force=True,
                                    verify_acls=False,
                                    add_to_trash=add_to_trash,
                                    deleted_by=deleted_by)
                    removed_objects.append(x_oid)
                except Exception as e:
                    sync_status = False
                    msg, log_msg = _("Failed to delete {object_type}: {x_oid}: {error}", log=True)
                    msg = msg.format(object_type=object_type, x_oid=x_oid, error=e)
                    log_msg = log_msg.format(object_type=object_type, x_oid=x_oid, error=e)
                    logger.warning(log_msg)
                    if interactive:
                        callback.error(msg)

        # Release lock.
        sync_lock.release_lock()

        if sync_status:
            main_msg = "Sync successful"
        else:
            main_msg = "Sync with errors"

        if not added_objects and not updated_objects \
        and not removed_objects and not failed_objects:
            msg, log_msg = _("{main_msg}. Nothing changed.", log=True)
            msg = msg.format(main_msg=main_msg)
            log_msg = log_msg.format(main_msg=main_msg)
        else:
            msg, log_msg = _("{main_msg}: adds: {adds} updates: {updates}: removes: {removes} failed: {failed} skipped: {skipped} unchanged: {unchanged}", log=True)
            msg = msg.format(main_msg=main_msg, adds=len(added_objects), updates=len(updated_objects),
                           removes=len(removed_objects), failed=len(failed_objects),
                           skipped=len(skipped_objects), unchanged=len(unchanged_objects))
            log_msg = log_msg.format(main_msg=main_msg, adds=len(added_objects), updates=len(updated_objects),
                           removes=len(removed_objects), failed=len(failed_objects),
                           skipped=len(skipped_objects), unchanged=len(unchanged_objects))
        logger.info(log_msg)

        if not sync_status:
            return callback.error(msg)

        return callback.ok(msg)

    @object_lock(full_lock=True)
    @backend.transaction
    @run_pre_post_add_policies()
    @audit_log()
    @object_changelog("add")
    def add(
        self,
        ldap_template: Union[str,None]=None,
        verbose_level: int=0,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add a resolver. """
        # A resolver is a trusted source: it writes the objects it gets
        # with verify_acls=False, into the unit the remote DN names, with
        # the IDs the remote server hands out. Deciding that some server is
        # allowed to do that is an admin decision, so creating a resolver
        # is one too. _prepare_add() only checks add:resolver on the unit,
        # which is delegatable.
        if config.auth_token and not config.auth_token.is_admin():
            msg = _("You need to be admin to add a resolver.")
            return callback.error(msg, exception=PermissionDenied)
        # Run parent class stuff e.g. verify ACLs.
        result = self._prepare_add(callback=callback, **kwargs)
        if result is False:
            return callback.error()

        # Update index.
        self.add_index('resolver_type', self.resolver_type)

        # Call child class method (to do token specific stuff):
        self._add(_caller=_caller,
                callback=callback,
                verbose_level=verbose_level,
                **kwargs)

        if ldap_template:
            if ldap_template not in self.templates:
                msg = _("Unknown template: {ldap_template}")
                msg = msg.format(ldap_template=ldap_template)
                return callback.error(msg)
            for x in self.templates[ldap_template]:
                val = self.templates[ldap_template][x]
                setattr(self, x, val)

        # New resolvers should be disabled to allow the admin to
        # manually sync units and add policies etc. before syncing
        # any group/user.
        return OTPmeObject.add(self, enabled=False,
                                verbose_level=verbose_level,
                                callback=callback, **kwargs)

    # Checked before the question: a resolver is admin only (see
    # verify_acl()), and _rename() alone asked only after it.
    @check_acls(['rename'])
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
        """ Rename resolver. """
        # Check if resolver is in use.
        try:
            rename_lock = locking.acquire_lock(LOCK_TYPE, self.lock_id, timeout=0)
        except LockWaitTimeout:
            msg = _("This resolver is currently running.")
            return callback.error(msg)

        try:
            msg = _("Rename resolver '{resolver_name}' to '{new_name}'?: ")
            msg = msg.format(resolver_name=self.name, new_name=new_name)
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()

            # Build new OID.
            new_oid = oid.get(object_type="resolver",
                                realm=self.realm,
                                site=self.site,
                                unit=self.unit,
                                name=new_name)

            return self._rename(new_oid=new_oid,
                                callback=callback,
                                _caller=_caller,
                                **kwargs)
        finally:
            # Release lock.
            rename_lock.release_lock()

    # "edit:sync_interval", which is what write_value_acls says. The
    # bare name was in no list, so the ACL that can be given out did
    # not reach the method that asks for it.
    @check_acls(['edit:sync_interval'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("set sync interval to {sync_interval}")
    def set_sync_interval(
        self,
        sync_interval: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Set resolver sync interval. """
        try:
            interval = units.time2int(sync_interval)
        except Exception:
            interval = None
        # 0 or less would run the resolver at every check of hostd.
        if interval is None or interval < 1:
            msg = _("Invalid sync interval: {sync_interval}")
            msg = msg.format(sync_interval=sync_interval)
            return callback.error(msg)

        msg = _("Set sync interval of resolver '{resolver_name}' to '{sync_interval}'?: ")
        msg = msg.format(resolver_name=self.name, sync_interval=sync_interval)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("set_sync_interval",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        self.sync_interval = interval
        return self._cache(callback=callback)

    def _add_objects_to_trash(self):
        """ Whether the objects this resolver deletes go to the trash.

        The default of a config parameter is written into a site only
        when the site is created; a site older than the parameter has
        no value, and the cascade answers None. That means the default:
        yes, as changelog_enabled() does. """
        value = self.get_config_parameter("add_resolver_objects_to_trash")
        if value is None:
            return True
        return bool(value)

    @check_acls(['get_objects'])
    @audit_log()
    def get_resolver_objects(
        self,
        object_types: Union[List,None]=None,
        return_type: str="name",
        run_policies: bool=True,
        force: bool=False,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Get all resolver objects. """
        if not self._check_object_types(object_types, callback=callback):
            return callback.error()
        if object_types is None:
            object_types = []
        if run_policies:
            try:
                self.run_policies("get_resolver_objects",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        if not object_types:
            object_types = self.object_types

        result = {}
        for object_type in object_types:
            object_list = backend.search(attribute="resolver",
                                        value=self.uuid,
                                        object_type=object_type,
                                        return_type=return_type)
            if not object_list:
                continue
            result[object_type] = object_list

        if _caller == "API":
            return result

        return callback.ok(result)

    # Locked and written for the changelog entry, as run().
    @check_acls(['delete:objects'])
    @object_lock(full_lock=True)
    @audit_log()
    @object_changelog("delete resolved objects")
    def delete_objects(
        self,
        object_types: Union[List,None]=None,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Delete resolver objects. """
        if not self._check_object_types(object_types, callback=callback):
            return callback.error()
        if object_types is None:
            object_types = []
        if not object_types:
            object_types = self.object_types

        try:
            del_lock = locking.acquire_lock(LOCK_TYPE, self.lock_id, timeout=0)
        except LockWaitTimeout:
            msg = _("This resolver is currently running.")
            return callback.error(msg)

        try:
            result = self._delete_objects(object_types=object_types,
                                        force=force,
                                        run_policies=run_policies,
                                        callback=callback,
                                        _caller=_caller)
        finally:
            del_lock.release_lock()

        # delete() calls us with changelog=False: it writes its own entry
        # and must not have the resolver written again after it is gone.
        if result is True and kwargs.get("changelog", True):
            self._cache(callback=callback)
        return result

    def _delete_objects(
        self,
        object_types: List,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        ):
        """ Delete resolver objects, with the lock held by delete_objects(). """
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("delete_objects",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        # Get all objects of this resolver.
        all_objects = self.get_resolver_objects(object_types=object_types,
                                                return_type="uuid",
                                                run_policies=False)
        # A plain ok(): delete() asks for a true value back.
        if not any(all_objects.values()):
            msg = _("Resolver '{name}' has no objects to delete.")
            msg = msg.format(name=self.name)
            callback.send(msg)
            return callback.ok()

        if not force and self.confirmation_policy != "force":
            found = []
            for object_type in sorted(all_objects):
                object_count = len(all_objects[object_type])
                msg = _("Resolver '{name}' added {count} objects of type {object_type}.")
                msg = msg.format(name=self.name, count=object_count, object_type=object_type)
                found.append(msg)
            if not self.ask_delete_confirmation(force=force,
                                        exception="\n".join(found),
                                        callback=callback):
                return callback.abort()

        failed = 0
        deleted_by = f"resolver:{self.name}"
        add_to_trash = self._add_objects_to_trash()
        # Users before their groups, groups before their units.
        for object_type in reversed(all_objects):
            object_list = all_objects[object_type]
            for uuid in object_list:
                o = backend.get_object(uuid=uuid)
                # Gone since the search, e.g. deleted with its unit.
                if not o:
                    continue
                msg, log_msg = _("Deleting {object_type}: {oid}", log=True)
                msg = msg.format(object_type=object_type, oid=o.oid)
                log_msg = log_msg.format(object_type=object_type, oid=o.oid)
                logger.debug(log_msg)
                callback.send(msg)
                try:
                    status = o.delete(force=True,
                                    verify_acls=False,
                                    add_to_trash=add_to_trash,
                                    deleted_by=deleted_by,
                                    callback=callback)
                except Exception as e:
                    config.raise_exception()
                    status = False
                    msg, log_msg = _("Failed to delete {object_type}: {oid}: {error}", log=True)
                    msg = msg.format(object_type=object_type, oid=o.oid, error=e)
                    log_msg = log_msg.format(object_type=object_type, oid=o.oid, error=e)
                    logger.warning(log_msg)
                    callback.send(msg)
                if status is False:
                    failed += 1

                # Write modified objects (e.g. groups)
                callback.write_modified_objects()
                # Release cached locks.
                callback.release_cache_locks()

        if failed:
            msg = _("{count} objects of resolver '{name}' could not be deleted.")
            msg = msg.format(count=failed, name=self.name)
            return callback.error(msg)

        return callback.ok()

    @check_acls(['delete:object'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("delete")
    def delete(
        self,
        delete_objects: bool=False,
        force: bool=False,
        run_policies: bool=True,
        verify_acls: bool=True,
        add_to_trash: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Delete resolver. """
        # Get parent object to check ACLs.
        parent_object = self.get_parent_object()
        if verify_acls:
            if not self.verify_acl("delete:object"):
                del_acl = f"delete:{self.type}"
                if not parent_object.verify_acl(del_acl):
                    sub_type = self.get_sub_type()
                    if not sub_type:
                        msg = denied_msg(self, "delete:object",
                                        others=[(parent_object, del_acl)])
                        return callback.error(msg, exception=PermissionDenied)
                    sub_type_acl = f"delete:{self.type}:{sub_type}"
                    if not parent_object.verify_acl(sub_type_acl,
                                    need_exact_acl=True):
                        msg = denied_msg(self, "delete:object",
                                others=[(parent_object, [del_acl, sub_type_acl])])
                        return callback.error(msg, exception=PermissionDenied)

        if run_policies:
            try:
                self.run_policies("delete", callback=callback, _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        try:
            del_lock = locking.acquire_lock(LOCK_TYPE, self.lock_id, timeout=0)
        except LockWaitTimeout:
            msg = _("This resolver is currently running.")
            return callback.error(msg)

        try:
            return self._delete(delete_objects=delete_objects,
                                force=force,
                                add_to_trash=add_to_trash,
                                verbose_level=verbose_level,
                                callback=callback)
        finally:
            del_lock.release_lock()

    def _delete(
        self,
        delete_objects: bool=False,
        force: bool=False,
        add_to_trash: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        ):
        """ Delete resolver, with the lock held by delete(). """
        # One question for the objects the resolver added, then the
        # usual one for the resolver.
        if not force and self.confirmation_policy != "force":
            if not delete_objects:
                found = []
                all_objects = self.get_resolver_objects()
                for object_type in sorted(all_objects):
                    object_count = len(all_objects[object_type])
                    if not object_count:
                        continue
                    msg = _("Resolver '{name}' added {count} objects of type {object_type}.")
                    msg = msg.format(name=self.name, count=object_count, object_type=object_type)
                    found.append(msg)
                if found:
                    msg = _("{objects}\nDelete these objects as well?: ")
                    msg = msg.format(objects="\n".join(found))
                    ask = callback.ask(msg)
                    if str(ask).lower() == "y":
                        delete_objects = True
            if not self.ask_delete_confirmation(force=force, callback=callback):
                return callback.abort()

        # With -f the resolver goes even when some of its objects did not,
        # and the command still fails, as it did.
        objects_failed = None
        if delete_objects:
            delete_status = self.delete_objects(force=True,
                                        changelog=False,
                                        verbose_level=verbose_level,
                                        callback=callback)
            if not delete_status:
                objects_failed = _("Deleting the objects of resolver '{name}' failed.")
                objects_failed = objects_failed.format(name=self.name)
                if not force:
                    return callback.error(objects_failed)

        # Delete object using parent class.
        del_status = OTPmeObject.delete(self, verbose_level=verbose_level,
                                        force=force,
                                        add_to_trash=add_to_trash,
                                        callback=callback)
        if del_status is False:
            return callback.error()
        if objects_failed:
            return callback.error(objects_failed)

        return callback.ok()

    def show_config(
        self,
        config_lines: str="",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Show resolver config. """
        lines = []

        if self.verify_acl("view:resolver_type"):
            lines.append(f'RESOLVER_TYPE="{self.resolver_type}"')
        else:
            lines.append('RESOLVER_TYPE=""')

        if self.verify_acl("view:sync_interval"):
            sync_interval = units.int2time(self.sync_interval)[0]
            lines.append(f'SYNC_INTERVAL="{sync_interval}"')
        else:
            lines.append('SYNC_INTERVAL=""')

        lines.append(f'SYNC_UNITS="{self.sync_units}"')

        key_attributes = []
        if self.verify_acl("view:key_attribute") \
        or self.verify_acl("edit:key_attribute"):
            for object_type in self.key_attributes:
                key_attr = self.key_attributes[object_type]
                key_attr_str = f"{object_type}[{key_attr}]"
                key_attributes.append(key_attr_str)
        lines.append(f'KEY_ATTRIBUTES="{",".join(key_attributes)}"')

        last_run = self.get_last_used_time()
        if last_run:
            last_run = datetime.datetime.fromtimestamp(last_run)
            last_run = last_run.strftime('%d.%m.%Y %H:%M:%S')
        else:
            last_run = "Never"
        lines.append(f'LAST_RUN="{last_run}"')

        # Append lines from child class.
        lines += config_lines

        return OTPmeObject.show_config(self,
                                    config_lines=lines,
                                    callback=callback,
                                    **kwargs)

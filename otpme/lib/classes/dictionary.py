# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
from typing import List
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
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import backend
from otpme.lib.spsc import SPSC
from otpme.lib.audit import audit_log
from otpme.lib.changelog import object_changelog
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

read_acls =   [
                    "dump",
                ]

write_acls =   []

# Adding and deleting a dictionary are the ACLs add:dictionary and
# delete:dictionary on its unit.
read_value_acls = {}
write_value_acls = {
                    "add"       : [ "words" ],
                    "set"       : [ "config" ],
                    "delete"    : [ "words" ],
            }

default_acls = []

recursive_default_acls = []

commands = {
    'add'   : {
            'default'    : {
                'missing'    : {
                    'method'            : 'add',
                    'oargs'             : ['dict_type'],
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
                    'method'            : cli.show_getter("dictionary"),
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
                    'args'              : ['realm'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'list'   : {
            'default'    : {
                'missing'    : {
                    'method'            : cli.list_getter("dictionary"),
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
                    'method'            : cli.list_getter("dictionary"),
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
    'move'      : {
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
    'dump'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'dump',
                    'job_type'          : 'process',
                    },
                },
            },
    # word_learning comes here as well, with guessing=True.
    'word_import'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_words',
                    'args'              : ['word_list'],
                    'oargs'             : ['guessing'],
                    'job_type'          : 'process',
                    },
                },
            },
    'word_export'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'dump',
                    'job_type'          : 'process',
                    },
                },
            },
    'clear'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'clear',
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
    result = _get_value_acls(read_value_acls, write_value_acls, split=split, **kwargs)
    config_params = config.get_config_parameters("dictionary")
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
    acls += config.get_default_acls("dictionary")
    return acls

def get_recursive_default_acls(**kwargs):
    acls = _get_recursive_default_acls(recursive_default_acls, **kwargs)
    acls += config.get_recursive_default_acls("dictionary")
    return acls

DEFAULT_UNIT = "dictionaries"

REGISTER_BEFORE = []
REGISTER_AFTER = [
                "otpme.lib.classes.unit",
                "otpme.lib.compression",
                ]

def register_hooks():
    # Run by dump() and add_words(). Not registered, an auth on action
    # policy refused them as unknown hooks.
    config.register_auth_on_action_hook("dictionary", "dump")
    config.register_auth_on_action_hook("dictionary", "add_words")

def register():
    register_oid()
    config.register_config_parameter(name="max_dictionary_name_len",
                                    ctype=int,
                                    default_value=64,
                                    setter=name_len_setter,
                                    object_types=['site', 'unit'])
    register_hooks()
    register_backend()
    register_base_object()
    register_object_unit()
    register_sync_settings()
    register_commands("dictionary", commands)
    # Shown by the management interface, searched by nothing else. The
    # password policy reads the type off the object.
    dict_types = ["dictionary"]
    config.register_index_attribute("dict_size", sync=["node:untrusted"],
                                    object_types=dict_types)
    config.register_index_attribute("dictionary_type",
                                    sync=["node:untrusted"],
                                    object_types=dict_types)
    config.register_recursive_default_acl("site", "+dictionary")
    config.register_default_acl("unit", "+dictionary")
    config.register_recursive_default_acl("unit", "+dictionary")

def register_object_unit():
    """ Register default unit for this object type. """
    config.register_default_unit("dictionary", DEFAULT_UNIT)
    config.register_base_object("unit", DEFAULT_UNIT, early=True)

def register_base_object():
    """ Base dictionaries to add. """
    base_dictionaries = {
            'de-male'           : {
                                    'pos'   : 0,
                                    'type'  : 'sorted-list',
                                },
            'de-female'         : {
                                    'pos'   : 1,
                                    'type'  : 'sorted-list',
                                },
            'de-surnames'       : {
                                    'pos'   : 2,
                                    'type'  : 'sorted-list',
                                },
            'at-surnames'       : {
                                    'pos'   : 3,
                                    'type'  : 'sorted-list',
                                },
            'de-top10000'       : {
                                    'pos'   : 4,
                                    'type'  : 'sorted-list',
                                },
            'us-female'         : {
                                    'pos'   : 5,
                                    'type'  : 'sorted-list',
                                },
            'us-male'           : {
                                    'pos'   : 6,
                                    'type'  : 'sorted-list',
                                },
            'us-surnames'       : {
                                    'pos'   : 7,
                                    'type'  : 'sorted-list',
                                },
            'en-top10000'       : {
                                    'pos'   : 8,
                                    'type'  : 'sorted-list',
                                },
            'abbreviations-it'  : {
                                    'pos'   : 9,
                                    'type'  : 'list',
                                },
            'german'            : {
                                    'pos'   : 10,
                                    'type'  : 'list',
                                },
            'english'           : {
                                    'pos'   : 11,
                                    'type'  : 'list',
                                },
            'common-passwords'  : {
                                    'pos'   : 12,
                                    'type'  : 'list',
                                },
            'german-guessing'   : {
                                    'pos'   : 13,
                                    'type'  : 'guessing',
                                },
            'english-guessing'  : {
                                    'pos'   : 14,
                                    'type'  : 'guessing',
                                },
        }
    # Register base dictionaries.
    x_sort = lambda x: base_dictionaries[x]['pos']
    for x_name in sorted(base_dictionaries, key=x_sort):
        x_type = base_dictionaries[x_name]['type']
        config.register_base_object(object_type="dictionary",
                                    name=x_name,
                                    stype=x_type)

def register_oid():
    full_oid_schema = [ 'realm', 'site', 'unit', 'name' ]
    read_oid_schema = [ 'realm', 'site', 'name' ]
    # OID regex stuff.
    unit_path_re = oid.object_regex['unit']['path']
    realm_name_re = oid.object_regex['realm']['name']
    site_name_re = oid.object_regex['site']['name']
    unit_name_re = oid.object_regex['unit']['name']
    dictionary_name_re = '([0-9a-z]([0-9a-z_.-]*[0-9a-z]){0,})'
    dictionary_path_re = f'{unit_path_re}[/]{dictionary_name_re}'
    # An OID is not a path, see accessgroup.py: no leading slash, and
    # the unit part is optional because the read OID has none.
    #dictionary_oid_re = f'dictionary|{dictionary_path_re}'
    dictionary_oid_re = (f'dictionary[|]{realm_name_re}[/]{site_name_re}'
                        f'([/]{unit_name_re})*[/]{dictionary_name_re}')
    oid.register_oid_schema(object_type="dictionary",
                            full_schema=full_oid_schema,
                            read_schema=read_oid_schema,
                            name_regex=dictionary_name_re,
                            path_regex=dictionary_path_re,
                            oid_regex=dictionary_oid_re)
    rel_path_getter = lambda x: x[2:]
    oid.register_rel_path_getter(object_type="dictionary",
                                getter=rel_path_getter)

def register_backend():
    """ Register object for the file backend. """
    dict_dir_extension = "dictionary"
    def path_getter(dict_oid, dict_uuid):
        return backend.config_path_getter(dict_oid, dict_dir_extension)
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
                'resolver',
                'script',
                ]
        return backend.rebuild_object_index("dictionary", objects, after)
    # Register object to config.
    config.register_object_type(object_type="dictionary",
                            version=2,
                            tree_object=True,
                            add_after=["unit", "resolver"],
                            sync_after=["user", "token"],
                            uniq_name=True,
                            object_cache=128,
                            cache_region="tree_object",
                            backup_attributes=['realm', 'site', 'name'])
    # Register object to backend.
    class_getter = lambda: Dictionary
    backend.register_object_type(object_type="dictionary",
                                dir_name_extension=dict_dir_extension,
                                class_getter=class_getter,
                                index_rebuild_func=index_rebuild,
                                path_getter=path_getter)

def register_sync_settings():
    """ Register sync settings. """
    config.register_object_sync(host_type="node", object_type="dictionary")
    config.register_object_sync(host_type="host", object_type="dictionary")

@match_class_typing
class Dictionary(OTPmeObject):
    """ Dictionary object. """
    commands = commands
    def __init__(
        self,
        object_id: Union[oid.OTPmeOid,None]=None,
        path: Union[str,None]=None,
        name: Union[str,None]=None,
        unit: Union[str,None]=None,
        site: Union[str,None]=None,
        realm: Union[str,None]=None,
        **kwargs,
        ):
        # Set our type (used in parent class)
        self.type = "dictionary"

        # Call parent class init.
        super().__init__(object_id=object_id,
                                        realm=realm,
                                        site=site,
                                        unit=unit,
                                        name=name,
                                        path=path,
                                        **kwargs)
        # Dictionary type.
        self.dictionary_type = "list"
        self.supported_dict_types = [ 'list', 'sorted-list', 'guessing' ]

        self._acls = get_acls()
        self._value_acls = get_value_acls()
        self._default_acls = get_default_acls()
        self._recursive_default_acls = get_recursive_default_acls()

        # Dictionaries should not inherit ACLs by default.
        self.acl_inheritance_enabled = False

        self.dictionary = {}
        self.dict_size = 0

        self._sync_fields = {
                            'host'  : {
                                'trusted'  : [
                                        "DICTIONARY",
                                        "DICTIONARY_TYPE",
                                        "DICT_SIZE",
                                        ]
                            },
                        }

    def upgrade_to_2(self, object_config):
        """ Version 2: the info has purposes, see upgrade_info_config(). """
        self.upgrade_info_config(object_config)

    def downgrade_to_1(self, object_config):
        """ A peer of version 1 knows no purposes of the info. """
        self.downgrade_info_config(object_config)

    def _get_object_config(self):
        """ Get object config dict. """
        object_config = {
                        'DICTIONARY'                : {
                                                        'var_name'      : 'dictionary',
                                                        'type'          : dict,
                                                        'incremental'   : False,
                                                        'required'      : False,
                                                        'compression'   : 'ZLIB',
                                                    },

                        'DICTIONARY_TYPE'           : {
                                                        'var_name'  : 'dictionary_type',
                                                        'type'      : str,
                                                        'required'  : False,
                                                    },
                        'DICT_SIZE'                      : {
                                                        'var_name'      : 'dict_size',
                                                        'type'          : int,
                                                        'required'      : False,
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

    @check_acls(['dump'])
    @audit_log()
    def dump(
        self,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Dump dictionary words. """
        if run_policies:
            try:
                self.run_policies("dump",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        dicts = {
            self.name : {
                    'dict'      : self.dictionary,
                    'dict_type' : self.dictionary_type,
                    }
                }
        spsc = SPSC(dictionaries=dicts)
        word_list = spsc.dump(self.name)
        if _caller != "API":
            word_list = "\n".join(word_list)
        return callback.ok(word_list)

    @object_lock()
    def update_dict_size(self):
        """ Update size of dictionary. """
        self.dict_size = stuff.get_dict_size(self.dictionary)
        # Update index.
        self.update_index("dict_size", self.dict_size)

    @check_acls(['delete:words'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("clear dictionary")
    def clear(
        self,
        force: bool=False,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Remove all dictionary data. """
        msg = _("Remove all {word_count} words from dictionary '{name}'?: ")
        msg = msg.format(word_count=len(self.dictionary), name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()
        self.dictionary = {}
        self.update_dict_size()
        return self._cache(callback=callback)

    @check_acls(['add:words'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("add words")
    def add_words(
        self,
        word_list: List,
        guessing: Union[bool,None]=None,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add words to dictionary.

        <guessing> says what the command made: the pieces of
        word_learning (True) or whole words of word_import (False). Put
        into a dictionary of the other kind they are never matched.
        """
        if guessing is not None:
            if guessing and self.dictionary_type != "guessing":
                msg = _("word_learning is for a dictionary of type guessing, {dict_name} is of type {dict_type}.")
                msg = msg.format(dict_name=self.name, dict_type=self.dictionary_type)
                return callback.error(msg)
            if not guessing and self.dictionary_type == "guessing":
                msg = _("word_import is for a dictionary of type list or sorted-list, {dict_name} is of type guessing.")
                msg = msg.format(dict_name=self.name)
                return callback.error(msg)

        msg = _("Add {word_count} words to dictionary '{dict_name}'?: ")
        msg = msg.format(word_count=len(word_list), dict_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                    callback=callback,
                                    _caller=_caller)
                self.run_policies("add_words",
                                    callback=callback,
                                    _caller=_caller)
            except Exception as e:
                return callback.error()

        position = len(self.dictionary)
        dict_changed = False
        for word in word_list:
            if word not in self.dictionary:
                position += 1
                self.dictionary[word] = position
                dict_changed = True

        if not dict_changed:
            return callback.ok()

        self.update_dict_size()

        return self._cache(callback=callback)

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
        """ Rename dictionary. """
        msg = _("Rename dictionary '{dict_name}' to '{new_name}'?: ")
        msg = msg.format(dict_name=self.name, new_name=new_name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        # Build new OID.
        new_oid = oid.get(object_type="dictionary",
                        realm=self.realm,
                        site=self.site,
                        unit=self.unit,
                        name=new_name)
        return self._rename(new_oid, callback=callback, _caller=_caller, **kwargs)

    @object_lock(full_lock=True)
    @backend.transaction
    @run_pre_post_add_policies()
    @audit_log()
    @object_changelog("add")
    def add(
        self,
        dict_type: str="list",
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add a dictionary. """
        # Run parent class stuff e.g. verify ACLs.
        result = self._prepare_add(callback=callback, **kwargs)
        if result is False:
            return callback.error()

        if not dict_type in self.supported_dict_types:
            msg = _("Unknown dictionary type: {dict_type}")
            msg = msg.format(dict_type=dict_type)
            return callback.error(msg)

        # Set dict type.
        self.dictionary_type = dict_type
        # Update index.
        self.add_index("dictionary_type", dict_type)
        # Update dict size.
        self.update_dict_size()

        # Add object using parent class.
        return OTPmeObject.add(self, verbose_level=verbose_level,
                                callback=callback, **kwargs)

    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("delete")
    def delete(
        self,
        force: bool=False,
        run_policies: bool=True,
        add_to_trash: bool=True,
        verify_acls: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Delete dictionary. """
        if not self.exists():
            return callback.error("Dictionary does not exist.")

        # As the other types: delete:object on the dictionary, or
        # delete:dictionary on its unit.
        parent_object = self.get_parent_object()
        if verify_acls:
            if not self.verify_acl("delete:object"):
                del_acl = f"delete:{self.type}"
                if not parent_object.verify_acl(del_acl):
                    msg = denied_msg(self, "delete:object",
                                    others=[(parent_object, del_acl)])
                    return callback.error(msg, exception=PermissionDenied)

        if run_policies:
            try:
                self.run_policies("delete", callback=callback, _caller=_caller)
            except Exception as e:
                return callback.error()

        if not self.ask_delete_confirmation(force=force, callback=callback):
            return callback.abort()

        # Delete object using parent class.
        return OTPmeObject.delete(self, verbose_level=verbose_level,
                                    force=force,
                                    add_to_trash=add_to_trash,
                                    callback=callback)


    def show_config(
        self,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Show dictionary config. """
        if not self.verify_acl("view_public:object"):
            msg = denied_msg(self, "view_public:object")
            return callback.error(msg, exception=PermissionDenied)
        lines = []
        lines.append(f'DICTIONARY_TYPE="{self.dictionary_type}"')
        lines.append(f'SIZE="{self.dict_size}"')
        return OTPmeObject.show_config(self,
                                    config_lines=lines,
                                    callback=callback,
                                    **kwargs)

    def show(self, **kwargs):
        """ Show dictionary details. """
        #if not self.verify_acl("view_public:object"):
        #    msg = ("Permission denied.")
        #    return callback.error(msg, exception=PermissionDenied)
        return self.show_config(**kwargs)

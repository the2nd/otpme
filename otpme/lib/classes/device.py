# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time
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
from otpme.lib.audit import audit_log
from otpme.lib.changelog import object_changelog
from otpme.lib.locking import object_lock
from otpme.lib.otpme_acl import check_acls
from otpme.lib.otpme_acl import denied_msg
from otpme.lib.job.callback import JobCallback
from otpme.lib.typing import match_class_typing
from otpme.lib.classes.otpme_object import OTPmeObject
from otpme.lib.classes.otpme_object import name_len_setter
from otpme.lib.classes.auth_handler import AuthHandler
from otpme.lib.protocols.utils import register_commands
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

DEFAULT_UNIT = "devices"
REGISTER_BEFORE = []
REGISTER_AFTER = ["otpme.lib.classes.site"]

read_acls = []
write_acls = []

read_value_acls = {
                    "view"      : [
                                    "mac_address",
                                    "roles",
                                    "accessgroups",
                                ],
                    # The other direction: not what this device holds,
                    # but who holds this device.
                    "find"      : [
                                    "roles",
                                    "accessgroups",
                                ],
            }

write_value_acls = {
                    "edit"    : [
                                    "mac_address",
                                ],
            }

default_acls = []

recursive_default_acls = []

commands = {
    'add'   : {
            'default'    : {
                'missing'    : {
                    'method'            : 'add',
                    'oargs'             : ['unit'],
                    'job_type'          : 'process',
                    },
                'exists'    : {
                    'method'            : 'add',
                    'oargs'             : ['unit'],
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
                    'method'            : cli.show_getter("device"),
                    'args'              : ['realm'],
                    'oargs'              : [
                                        'max_len',
                                        'show_all',
                                        'output_fields',
                                        'max_roles',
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
                    'method'            : cli.list_getter("device"),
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
                    'method'            : cli.list_getter("device"),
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
    'mac'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_mac',
                    'args'              : ['mac_address'],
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
    'show_config'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'show_config_parameters',
                    'oargs'              : ['parameter'],
                    'job_type'          : 'thread',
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

def get_acls(**kwargs):
    return _get_acls(read_acls, write_acls, **kwargs)

def get_value_acls(split=False, **kwargs):
    result = _get_value_acls(read_value_acls, write_value_acls, split=split, **kwargs)
    config_params = config.get_config_parameters("device")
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
    acls += config.get_default_acls("device")
    return acls

def get_recursive_default_acls(**kwargs):
    acls = _get_recursive_default_acls(recursive_default_acls, **kwargs)
    acls += config.get_recursive_default_acls("device")
    return acls

def register():
    register_oid()
    config.register_config_parameter(name="max_device_name_len",
                                    ctype=int,
                                    default_value=64,
                                    setter=name_len_setter,
                                    object_types=['site', 'unit'])
    register_backend()
    register_object_unit()
    register_sync_settings()
    register_hooks()
    register_commands("device", commands)
    config.register_recursive_default_acl("site", "+device")
    config.register_default_acl("unit", "+device")
    config.register_recursive_default_acl("unit", "+device")

def register_hooks():
    # OTPmeDevice.change_mac() asks the policies for it; unregistered, an
    # auth on action policy refused it as an unknown hook. A host runs
    # it as well and registers it in host.py.
    config.register_auth_on_action_hook("device", "change_mac")

def register_object_unit():
    """ Register default unit for this object type. """
    config.register_base_object("unit", DEFAULT_UNIT)
    config.register_default_unit("device", DEFAULT_UNIT)

def register_oid():
    full_oid_schema = [ 'realm', 'site', 'unit', 'name' ]
    # Device names are unique in the realm, as host names are: MAB finds
    # a device of any site, and so does a name. The read OID needs no
    # site (see OTPmeObject._name_in_use()).
    read_oid_schema = [ 'realm', 'name' ]
    # OID regex stuff.
    unit_path_re = oid.object_regex['unit']['path']
    realm_name_re = oid.object_regex['realm']['name']
    site_name_re = oid.object_regex['site']['name']
    unit_name_re = oid.object_regex['unit']['name']
    device_name_re = '([0-9a-z]([0-9a-z_.-]*[0-9a-z]){0,})'
    device_path_re = f'{unit_path_re}[/]{device_name_re}'
    # An OID is not a path, see accessgroup.py: no leading slash. The
    # read OID is "device|<realm>/<device>", the full one has site and
    # unit. "device|<realm>/<site>/<device>", the read OID of before, is
    # taken as well: decode_oid() makes the new one of it.
    #device_oid_re = f'device|{device_path_re}'
    device_oid_re = (f'device[|]{realm_name_re}[/]'
                    f'({site_name_re}([/]{unit_name_re})*[/])?{device_name_re}')
    oid.register_oid_schema(object_type="device",
                            full_schema=full_oid_schema,
                            read_schema=read_oid_schema,
                            name_regex=device_name_re,
                            path_regex=device_path_re,
                            oid_regex=device_oid_re)
    # Everything after realm and site: the unit can be a sub unit.
    rel_path_getter = lambda x: x[2:]
    oid.register_rel_path_getter(object_type="device",
                                getter=rel_path_getter)

def register_sync_settings():
    """ Register sync settings. """
    config.register_object_sync(host_type="node", object_type="device")

def register_backend():
    """ Register object for the file backend. """
    device_dir_extension = "device"
    def path_getter(device_oid, device_uuid):
        return backend.config_path_getter(device_oid, device_dir_extension)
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
                ]
        return backend.rebuild_object_index("device", objects, after)
    # Register index attributes.
    # Looked up when a device is recognised by its address, which
    # happens where the login is answered. A host has one too, see
    # host.py; both write it through OTPmeDevice.change_mac().
    config.register_index_attribute("mac_address", sync=["node:untrusted"],
                                    object_types=["device"])
    # Register object to config.
    config.register_object_type(object_type="device",
                            version=2,
                            tree_object=True,
                            uniq_name=True,
                            add_after=["node"],
                            object_cache=1024,
                            cache_region="tree_object",
                            backup_attributes=['realm', 'site', 'name'])
    # Register object to backend.
    class_getter = lambda: Device
    backend.register_object_type(object_type="device",
                                dir_name_extension=device_dir_extension,
                                class_getter=class_getter,
                                index_rebuild_func=index_rebuild,
                                path_getter=path_getter)

@match_class_typing
class OTPmeDevice(OTPmeObject):
    """ Class that implements OTPme device object. """
    def __init__(
        self,
        object_id: Union[oid.OTPmeOid,None]=None,
        **kwargs,
        ):
        # Call parent class init.
        super().__init__(object_id=object_id, **kwargs)
        # List and dict attributes must be set after calling super because
        # self.incremental_update is only available after calling super.
        self.mac_address = None
        self.track_last_used = True

    def authenticate(self, **kwargs):
        """ Wrapper to call auth handler. """
        auth_handler = AuthHandler()
        start_time = time.time()
        auth_status = auth_handler.authenticate(user=self, **kwargs)
        end_time = time.time()
        duration = float(end_time - start_time)
        log_msg = _("Authentication took {duration} seconds.", log=True)[1]
        log_msg = log_msg.format(duration=duration)
        logger.debug(log_msg)
        return auth_status

    @check_acls(['edit:mac_address'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change MAC address to {mac_address}")
    def change_mac(
        self,
        mac_address: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Set device MAC address, or remove it with "". """
        if mac_address == "":
            new_mac = None
            if not self.mac_address:
                msg = _("No MAC address set.")
                return callback.error(msg)
        else:
            # Stored in one form, see stuff.normalize_mac().
            new_mac = stuff.normalize_mac(mac_address)
            if not new_mac:
                msg = _("Invalid MAC address.")
                return callback.error(msg)
            if self.mac_address == new_mac:
                msg = _("MAC address already set to: {mac_address}")
                msg = msg.format(mac_address=new_mac)
                return callback.error(msg)
            # One host or device per MAC address in the realm: MAB finds
            # it by its address alone. An address set before it was
            # normalized may be in upper case.
            result = backend.search(attribute="mac_address",
                                    values=[new_mac, new_mac.upper()],
                                    return_type="oid")
            result = [x for x in result if x != self.oid]
            if result:
                msg = _("MAC address already exists: {object}")
                msg = msg.format(object=result[0])
                return callback.error(msg)

        if new_mac:
            msg = _("Change MAC address of {object_type} '{object_name}' to '{mac_address}'?: ")
            msg = msg.format(object_type=self.type,
                            object_name=self.name,
                            mac_address=new_mac)
        else:
            msg = _("Remove MAC address of {object_type} '{object_name}'?: ")
            msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_mac",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.mac_address = new_mac
        if new_mac:
            self.update_index('mac_address', new_mac)
        else:
            self.del_index('mac_address')
        return self._cache(callback=callback)

    def show_config(self, config_lines=None, callback: JobCallback=default_callback, **kwargs):
        """ Show role config. """
        if config_lines is None:
            config_lines = []
        if not self.verify_acl("view_public:object"):
            msg = denied_msg(self, "view_public:object")
            return callback.error(msg, exception=PermissionDenied)

        if self.verify_acl("view:mac_address"):
            config_lines.append(f'MAC="{self.mac_address}"')
        else:
            config_lines.append('MAC=""')

        return OTPmeObject.show_config(self,
                                    config_lines=config_lines,
                                    callback=callback,
                                    **kwargs)

    def show(self, **kwargs):
        """ Show role details. """
        #if not self.verify_acl("view_public:object"):
        #    msg = ("Permission denied.")
        #    return callback.error(msg, exception=PermissionDenied)
        return self.show_config(**kwargs)

@match_class_typing
class Device(OTPmeDevice):
    """ Class that implements OTPme device object. """
    commands = commands

    @classmethod
    def get_backup_data(cls, object_id, object_uuid, object_config, file_content):
        result = backend.search(object_type="accessgroup",
                                attribute="device",
                                value=object_uuid,
                                realm=config.realm,
                                site=config.site,
                                return_type="uuid")
        file_content['accessgroups'] = result
        result = backend.search(object_type="role",
                                attribute="device",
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
                x.add_device(device_name=object_id.name,
                            device_uuid=object_uuid,
                            force=True,
                            verify_acls=False,
                            changelog=False,
                            callback=callback)
                x._write(callback=callback)

    def __init__(
        self,
        object_id: Union[oid.OTPmeOid,None]=None,
        **kwargs,
        ):
        self.type = "device"
        # Call parent class init.
        super().__init__(object_id=object_id, **kwargs)

        self._acls = get_acls()
        self._value_acls = get_value_acls()
        self._default_acls = get_default_acls()
        self._recursive_default_acls = get_recursive_default_acls()

        # Roles should not inherit ACLs by default.
        self.acl_inheritance_enabled = False

        self._sync_fields = {
                    'host'  : {
                        'trusted'  : [
                            "MAC_ADDRESS",
                            ]
                        },

                    'node'  : {
                        'untrusted'  : [
                            "MAC_ADDRESS",
                            "CONFIG_PARAMS:vlans",
                            ]
                        },
                    }

    def _set_name(self, name: str):
        """ Set object name. """
        # Make sure name is lowercase.
        self.name = name.lower()

    def set_variables(self):
        """ Set instance variables. """
        return True

    def upgrade_to_2(self, object_config):
        """ Version 2: the info has purposes, see upgrade_info_config(). """
        self.upgrade_info_config(object_config)

    def downgrade_to_1(self, object_config):
        """ A peer of version 1 knows no purposes of the info. """
        self.downgrade_info_config(object_config)

    def _get_object_config(self):
        """ Get object config dict. """
        object_config = {
                        'MAC_ADDRESS'               : {
                                                        'var_name'  : 'mac_address',
                                                        'type'      : str,
                                                        'required'  : False,
                                                    },
                        }

        return object_config

    @object_lock(full_lock=True)
    @backend.transaction
    @run_pre_post_add_policies()
    @audit_log()
    @object_changelog("add")
    def add(
        self,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add a device. """
        # Run parent class stuff e.g. verify ACLs.
        result = self._prepare_add(check_exists=True,
                                    callback=callback,
                                    **kwargs)
        if result is False:
            return callback.error()
        # Add device.
        add_result = super().add(callback=callback, **kwargs)
        # Check for default accessgroup. We hold its UUID, as with the
        # role below: the setter checked add:device on just that one.
        device_ag = self.get_config_parameter("devices_accessgroup",
                                                apply_getter=False)
        if device_ag:
            ag = backend.get_object(object_type="accessgroup", uuid=device_ag)
            if ag:
                ag.add_device(device_name=self.name,
                            device_uuid=self.uuid,
                            force=True,
                            verify_acls=False,
                            callback=callback)
                ag._cache(callback=callback)
            else:
                msg = _("Unknown accessgroup: {ag}")
                msg = msg.format(ag=device_ag)
                callback.error(msg)
        # Check for default role. We hold the roles UUID, so resolve it
        # without the getter (which gives us "<site>/<name>").
        device_role = self.get_config_parameter("devices_role",
                                                apply_getter=False)
        if device_role:
            role = backend.get_object(object_type="role", uuid=device_role)
            if role:
                role.add_device(device_name=self.name,
                                device_uuid=self.uuid,
                                force=True,
                                verify_acls=False,
                                callback=callback)
                role._cache(callback=callback)
            else:
                msg = _("Unknown role: {role}")
                msg = msg.format(role=device_role)
                callback.error(msg)
        return add_result

    @object_lock(full_lock=True)
    @backend.transaction
    def delete(
        self,
        force: bool=False,
        verify_acls: bool=True,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Delete a device. """
        if not self.exists():
            return callback.error("Device does not exist.")

        # Get parent object to check ACLs.
        parent_object = self.get_parent_object()
        if verify_acls:
            if not self.verify_acl("delete:object"):
                del_acl = f"delete:{self.type}"
                if not parent_object.verify_acl(del_acl):
                    msg = denied_msg(self, "delete:object",
                                    others=[(parent_object, del_acl)])
                    return callback.error(msg, exception=PermissionDenied)

        exception = None
        if not force:
            exception = self.get_passwords_notice()
        if not self.ask_delete_confirmation(force=force,
                                            exception=exception,
                                            callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("delete", callback=callback, _caller=_caller)
            except Exception as e:
                return callback.error()

        # Not before here: the delete is allowed, confirmed and will
        # happen. Done first, it stayed done when the delete did not.
        # Check for default accessgroup.
        result = backend.search(object_type="accessgroup",
                                attribute="device",
                                value=self.uuid,
                                realm=config.realm,
                                site=config.site,
                                return_type="instance")
        for ag in result:
            ag.remove_device(device_name=self.name,
                            device_uuid=self.uuid,
                            force=True,
                            verify_acls=False,
                            callback=callback)
            ag._cache(callback=callback)

        # Check for default role.
        result = backend.search(object_type="role",
                                attribute="device",
                                value=self.uuid,
                                realm=config.realm,
                                return_type="instance")
        for role in result:
            role.remove_device(device_name=self.name,
                                device_uuid=self.uuid,
                                force=True,
                                verify_acls=False,
                                callback=callback)
            role._cache(callback=callback)

        return super().delete(callback=callback, **kwargs)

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
        """ Rename device. """
        # As add() does.
        new_name = new_name.lower()
        msg = _("Rename device '{device_name}' to '{new_name}'?: ")
        msg = msg.format(device_name=self.name, new_name=new_name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        # Build new OID.
        new_oid = oid.get(object_type="device",
                        realm=self.realm,
                        site=self.site,
                        unit=self.unit,
                        name=new_name)
        return self._rename(new_oid, callback=callback, _caller=_caller, **kwargs)

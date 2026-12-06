# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import stuff
from otpme.lib import config
from otpme.lib.otpme_acl import denied_msg
from otpme.lib import backend
from otpme.lib import otpme_acl
from otpme.lib.humanize import units
from otpme.lib.audit import audit_log
from otpme.lib.changelog import object_changelog
from otpme.lib.locking import object_lock
from otpme.lib.otpme_acl import check_acls
from otpme.lib.classes.policy import Policy
from otpme.lib.protocols.utils import register_commands
from otpme.lib.classes.unit import register_subtype_add_acl
from otpme.lib.classes.unit import register_subtype_del_acl

from otpme.lib.classes.policy \
            import get_acls \
            as _get_acls
from otpme.lib.classes.policy \
            import get_value_acls \
            as _get_value_acls
from otpme.lib.classes.policy \
            import get_default_acls \
            as _get_default_acls
from otpme.lib.classes.policy \
            import get_recursive_default_acls \
            as _get_recursive_default_acls

from otpme.lib.exceptions import *

logger = config.logger

default_callback = config.get_callback()

POLICY_TYPE="authonaction"
BASE_POLICY_NAME = "auth_on_action"
REGISTER_BEFORE = ['otpme.lib.policy.defaultpolicies.defaultpolicies']
# We need to register after all objects to be able to add this policy to all.
REGISTER_AFTER = ['otpme.lib.classes']

# Hooks that are valid for all object types we support.
DEFAULT_HOOKS = [
                'add',
                'modify',
                'rename',
                'delete',
                'add_acl',
                'del_acl',
                'enable',
                'disable',
                'change_unit',
                'add_policy',
                'remove_policy',
                'add_attribute',
                'del_attribute',
                'add_extension',
                'remove_extension',
                'add_object_class',
                'del_object_class',
                'remove_orphans',
                'change_description',
                # Run by OTPmeObject for nearly every type, and registered
                # for none or few: a policy refused them as unknown hooks.
                'change_info',
                'change_auto_disable',
                'change_auto_delete',
                'disable_acl_inheritance',
                'enable_acl_inheritance',
                # Non-modify hooks.
                'export',
                'get_acls',
                'show_config_parameters',
                ]
# Object types whose parent is not a unit (see get_parent_uuid()), a unit
# never runs their pre_add_/post_add_ hooks: a realm has no parent, a
# site is added to the realm and a token to its user.
NOT_ADDED_TO_UNIT = ['realm', 'site', 'token']


read_acls =  []
write_acls =  []

read_value_acls = {
                "view"      : [
                            "hooks",
                            "whitelist",
                            "reauth_timeout",
                            "reauth_expiry",
                            ],
            }

write_value_acls = {
                "edit"      : [
                            "reauth_timeout",
                            "reauth_expiry",
                            ],
                "add"       : [
                            "hook",
                            "whitelist",
                            ],
                "remove"    : [
                            "hook",
                            "whitelist",
                            ],
                }

default_acls = [
                f'unit:add:policy:{POLICY_TYPE}',
                f'unit:del:policy:{POLICY_TYPE}',
            ]

recursive_default_acls = default_acls

commands = {
    'add'   : {
            'default'    : {
                'missing'    : {
                    'method'            : 'add',
                    'job_type'          : 'process',
                    },
                },
            },
    'add_hook'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_hook',
                    'args'              : ['object_type', 'hook_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_hook'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_hook',
                    'args'              : ['object_type', 'hook_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'update_hooks'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'update_hooks',
                    'job_type'          : 'process',
                    },
                },
            },
    'reauth_timeout'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_reauth_timeout',
                    'args'              : ['reauth_timeout'],
                    'job_type'          : 'process',
                    },
                },
            },
    'reauth_expiry'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_reauth_expiry',
                    'args'              : ['reauth_expiry'],
                    'job_type'          : 'process',
                    },
                },
            },
    'whitelist_token'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_whitelist',
                    'args'              : ['token_path'],
                    'job_type'          : 'process',
                    },
                },
            },
    'unwhitelist_token'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_whitelist',
                    'args'              : ['token_path'],
                    'job_type'          : 'process',
                    },
                },
            },
    'whitelist_role'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_whitelist',
                    'args'              : ['role_path'],
                    'job_type'          : 'process',
                    },
                },
            },
    'unwhitelist_role'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_whitelist',
                    'args'              : ['role_path'],
                    'job_type'          : 'process',
                    },
                },
            },
    }

def get_acls(split=False, **kwargs):
    """ Get all supported object ACLs """
    if split:
        otpme_policy_read_acls, \
        otpme_policy_write_acls = _get_acls(split=split, **kwargs)
        _read_acls = otpme_acl.merge_acls(read_acls, otpme_policy_read_acls)
        _write_acls = otpme_acl.merge_acls(write_acls, otpme_policy_write_acls)
        return _read_acls, _write_acls
    otpme_policy_acls = _get_acls(**kwargs)
    _acls = otpme_acl.merge_acls(read_acls, write_acls)
    _acls = otpme_acl.merge_acls(_acls, otpme_policy_acls)
    return _acls

def get_value_acls(split=False, **kwargs):
    """ Get all supported object value ACLs """
    if split:
        otpme_policy_read_value_acls, \
        otpme_policy_write_value_acls = _get_value_acls(split=split, **kwargs)
        _read_value_acls = otpme_acl.merge_value_acls(read_value_acls,
                                                    otpme_policy_read_value_acls)
        _write_value__acls = otpme_acl.merge_value_acls(write_value_acls,
                                                        otpme_policy_write_value_acls)
        return _read_value_acls, _write_value__acls
    otpme_policy_value_acls = _get_value_acls(**kwargs)
    _acls = otpme_acl.merge_value_acls(read_value_acls, write_value_acls)
    _acls = otpme_acl.merge_value_acls(_acls, otpme_policy_value_acls)
    return _acls

def get_default_acls():
    """ Get all supported object default ACLs """
    policy_default_acls = _get_default_acls()
    _acls = otpme_acl.merge_acls(default_acls, policy_default_acls)
    return _acls

def get_recursive_default_acls():
    """ Get all supported object recursive default ACLs """
    policy_recursive_default_acls = _get_recursive_default_acls()
    _acls = otpme_acl.merge_acls(recursive_default_acls,
                                policy_recursive_default_acls)
    return _acls

def register():
    """ Registger policy type. """
    register_hooks()
    register_policy_type()
    register_policy_object()
    register_commands("policy",
                    commands,
                    sub_type=POLICY_TYPE,
                    sub_type_attribute="policy_type")
    register_shared_objects()
    register_config_properties()
    policy_acl = f'policy:{POLICY_TYPE}'
    register_subtype_add_acl(policy_acl)
    register_subtype_del_acl(policy_acl)

def register_hooks():
    config.register_auth_on_action_hook("policy", "add_hook")
    config.register_auth_on_action_hook("policy", "remove_hook")
    config.register_auth_on_action_hook("policy", "update_hooks")
    config.register_auth_on_action_hook("policy", "add_whitelist")
    config.register_auth_on_action_hook("policy", "remove_whitelist")
    config.register_auth_on_action_hook("policy", "change_reauth_expiry")
    config.register_auth_on_action_hook("policy", "change_reauth_timeout")
    config.register_auth_on_action_hook("policy", "show_config_parameters")

def register_object_hooks():
    """ The hooks every object type has, and the add hooks of units.

    Called when a policy is loaded, by then every object type is
    registered. update_hooks_man.py calls it too, to list the hooks in
    the man pages.
    """
    # For units we have to support the "add" hook for each in-tree object.
    for x in config.tree_object_types:
        if x in NOT_ADDED_TO_UNIT:
            continue
        hook = f"pre_add_{x}"
        config.register_auth_on_action_hook('unit', hook)
        hook = f"post_add_{x}"
        config.register_auth_on_action_hook('unit', hook)
    for x in config.tree_object_types:
        for hook in DEFAULT_HOOKS:
            config.register_auth_on_action_hook(x, hook)

def register_shared_objects():
    from otpme.lib.multiprocessing import register_shared_dict
    register_shared_dict("first_reauth")
    register_shared_dict("last_reauth")

def register_config_properties():
    config.register_property(name="first_reauth", getx=first_reauth_getter)
    config.register_property(name="last_reauth", getx=last_reauth_getter)

def last_reauth_getter(self):
    """ Last re-auth done by auth_on_action() policy. """
    from otpme.lib.multiprocessing import last_reauth
    return last_reauth

def first_reauth_getter(self):
    """ First re-auth done by auth_on_action() policy. """
    from otpme.lib.multiprocessing import first_reauth
    return first_reauth

def register_policy_type():
    """ Register policy type. """
    config.register_sub_object_type("policy", POLICY_TYPE, version=1)
    config.register_config_var("reauth_callback", object, None)

def register_policy_object():
    """ Register policy object. """
    # Register policy for all in-tree objects.
    for object_type in config.tree_object_types:
        # Register policy as default policy for new objects.
        config.register_default_policy(object_type, BASE_POLICY_NAME)
    # Register policy as base object.
    config.register_base_object(object_type="policy",
                                name=BASE_POLICY_NAME,
                                stype=POLICY_TYPE)

class AuthonactionPolicy(Policy):
    """ Class that implements OTPme auth on action policy. """
    def __init__(self, object_id=None, name=None,
        realm=None, site=None, path=None, **kwargs):

        # Call parent class init.
        super().__init__(object_id=object_id,
                                                    realm=realm,
                                                    site=site,
                                                    name=name,
                                                    path=path,
                                                    **kwargs)
        # Set policy type.
        self.policy_type = POLICY_TYPE

        self._acls = get_acls()
        self._value_acls = get_value_acls()
        self._default_acls = get_default_acls()
        self._recursive_default_acls = get_recursive_default_acls()

        # Set default values.
        #self.hooks = {}
        # Hooks the admin removed by hand. They are remembered to not re-add
        # them on update_hooks().
        #self.removed_hooks = {}
        self.object_types = config.tree_object_types
        register_object_hooks()

        # Timeout after a user is asked for reauth if no action was done which
        # normally requires a reauth. We use 30s by default to prevent repeatedly
        # reauth e.g. when adding ACLs recursive.
        self.reauth_timeout = 30
        # Timeout after a reauth is expired and the user is asked for reauth.
        self.reauth_expiry = 0

        # Whitelisted tokens/roles that are not required to reauth.
        #self.whitelist = {}

        self._sub_sync_fields = {}
        #self._sub_sync_fields = {
        #            'host'  : {
        #                'trusted'  : [
        #                    #"EXTENSIONS",
        #                    #"OBJECT_CLASSES",
        #                    ]
        #                }
        #            }

    def _get_object_config(self):
        """ Merge policy config with config from parent class. """
        policy_config = {
            'HOOKS'  : {
                                            'var_name'      : 'hooks',
                                            'type'          : dict,
                                            'required'      : False,
                                        },
            'REMOVED_HOOKS'  : {
                                            'var_name'      : 'removed_hooks',
                                            'type'          : dict,
                                            'required'      : False,
                                        },
            'WHITELIST'  : {
                                            'var_name'      : 'whitelist',
                                            'type'          : dict,
                                            'required'      : False,
                                        },
            'REAUTH_TIMEOUT'  : {
                                            'var_name'      : 'reauth_timeout',
                                            'type'          : int,
                                            'required'      : False,
                                        },
            'REAUTH_EXPIRY'  : {
                                            'var_name'      : 'reauth_expiry',
                                            'type'          : int,
                                            'required'      : False,
                                        },
            }

        # Use parent class method to merge policy configs.
        return Policy._get_object_config(self, policy_config=policy_config)

    def remove_orphans(
        self,
        force=False,
        run_policies=True,
        verbose_level=0,
        recursive=False,
        callback=default_callback,
        _caller="API",
        **kwargs,
        ):
        """ Remove orphan UUIDs. """
        extra_ref_lists = [
                ('whitelist', None, None, 'dict_lists_typed'),
                ]
        return super().remove_orphans(force=force,
                                    run_policies=run_policies,
                                    verbose_level=verbose_level,
                                    recursive=recursive,
                                    extra_ref_lists=extra_ref_lists,
                                    callback=callback,
                                    _caller=_caller,
                                    **kwargs)

    def set_variables(self):
        """ Set instance variables. """
        # Run parent class method that may override default values with those
        # read from config.
        Policy.set_variables(self)

    def test(self, force=False, verbose_level=0,
        _caller="API", callback=default_callback):
        """ Test the policy. """
        challenge = stuff.gen_secret(32)
        try:
            callback.auth_jwt(reason="authonaction",
                            challenge=challenge)
        except OTPmeException as e:
            return callback.error(_("JWT auth failed."))
        return callback.ok(_("JWT auth succeeded."))

    def handle_hook(self, hook_object, hook_name,
        callback=default_callback, **kwargs):
        """ Handle policy hooks. """
        if "interactive" in config.ignore_policy_tags:
            if config.debug_level("policies") > 0:
                log_msg = _("AuthonactionPolicy disabled by <config.ignore_policy_tags>.", log=True)[1]
                logger.debug(log_msg)
            return callback.ok()

        if hook_object.type not in self.hooks:
            return callback.ok()

        if hook_name not in self.hooks[hook_object.type]:
            return callback.ok()

        if not config.auth_token:
            _caller = kwargs['_caller']
            if _caller == "API":
                return callback.ok()
            if config.use_api:
                return callback.ok()
            msg = _("Cannot run policy without auth token: {oid}")
            msg = msg.format(oid=self.oid)
            raise self.policy_exception(msg)

        if '_caller' not in kwargs:
            msg = _("AuthonactionPolicy needs <_caller>.")
            raise OTPmeException(msg)

        if callback.api_mode:
            if config.reauth_callback:
                callback = config.reauth_callback
                log_msg = _("Using callback from previous call to do reauth.", log=True)[1]
                logger.debug(log_msg)

        if callback.api_mode:
            return

        config.reauth_callback = callback

        # An admin working as another token logs in again as themselves:
        # the one asked is the one at the keyboard.
        reauth_token = config.org_auth_token or config.auth_token

        # Check if token is whitelisted.
        try:
            token_whitelist = self.whitelist['token']
        except Exception:
            token_whitelist = []

        if token_whitelist:
            if reauth_token.uuid in token_whitelist:
                return callback.ok()

        # Check if token is whitelisted by role.
        try:
            role_whitelist = self.whitelist['role']
        except Exception:
            role_whitelist = []

        if role_whitelist:
            # A token in a role counts however deep the roles are nested.
            token_roles = reauth_token.get_roles(return_type="uuid",
                                                recursive=True)
            for role_uuid in token_roles:
                if role_uuid in role_whitelist:
                    return callback.ok()

        do_reauth = True
        reauth_expired = False
        if self.reauth_expiry > 0:
            if reauth_token.uuid in config.first_reauth:
                first_reauth = config.first_reauth[reauth_token.uuid]
                reauth_age = time.time() - first_reauth
                if reauth_age > self.reauth_expiry:
                    reauth_expired = True
                    config.first_reauth.pop(reauth_token.uuid)

        if not reauth_expired:
            if self.reauth_timeout > 0:
                if reauth_token.uuid in config.last_reauth:
                    last_reauth = config.last_reauth[reauth_token.uuid]
                    reauth_age = time.time() - last_reauth
                    if reauth_age < self.reauth_timeout:
                        do_reauth = False

        if config.use_api:
            do_reauth = False
        if config.socket_auth:
            do_reauth = False

        if do_reauth:
            msg = _("You need to re-authenticate for this action.")
            callback.send(msg)
            # Verify auth token.
            challenge = stuff.gen_secret(32)
            try:
                callback.auth_jwt(reason="authonaction",
                                challenge=challenge)
            except Exception as e:
                if reauth_token.uuid in config.first_reauth:
                    config.first_reauth.pop(reauth_token.uuid)
                if reauth_token.uuid in config.last_reauth:
                    config.last_reauth.pop(reauth_token.uuid)
                #config.raise_exception()
                raise self.policy_exception("Authentication failed.") from e

        # Set first re-auth time.
        if reauth_token.uuid not in config.first_reauth:
            config.first_reauth[reauth_token.uuid] = time.time()

        # Set last re-auth time.
        config.last_reauth[reauth_token.uuid] = time.time()

    @check_acls(['edit:reauth_timeout'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change reauth timeout to {reauth_timeout}")
    def change_reauth_timeout(self, reauth_timeout=0, force=False,
        run_policies=True, _caller="API", callback=default_callback, **kwargs):
        """ Change reauth timeout for this policy. """
        msg = _("Change reauth timeout of policy '{policy_name}' to '{reauth_timeout}'?: ")
        msg = msg.format(policy_name=self.name, reauth_timeout=reauth_timeout)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        try:
            reauth_timeout = units.time2int(reauth_timeout, time_unit="s")
        except Exception as e:
            msg = _("Invalid value for reauth timeout: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)

        if self.reauth_expiry > 0:
            if reauth_timeout > self.reauth_expiry:
                msg = _("Reauth timeout must be lower than reauth_expiry: {reauth_expiry}")
                msg = msg.format(reauth_expiry=self.reauth_expiry)
                return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_reauth_timeout",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        self.reauth_timeout = reauth_timeout

        return self._cache(callback=callback)

    @check_acls(['edit:reauth_expiry'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change reauth expiry to {reauth_expiry}")
    def change_reauth_expiry(self, reauth_expiry=0, force=False,
        run_policies=True, _caller="API", callback=default_callback, **kwargs):
        """ Change reauth expiry for this policy. """
        msg = _("Change reauth expiry of policy '{policy_name}' to '{reauth_expiry}'?: ")
        msg = msg.format(policy_name=self.name, reauth_expiry=reauth_expiry)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        try:
            reauth_expiry = units.time2int(reauth_expiry, time_unit="s")
        except Exception as e:
            msg = _("Invalid value for reauth expiry: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)

        # 0 is no expiry, and has to stay possible to go back to.
        if self.reauth_timeout > 0 and reauth_expiry > 0:
            if self.reauth_timeout > reauth_expiry:
                msg = _("Reauth expiry must be higher than reauth_timeout: {reauth_timeout}")
                msg = msg.format(reauth_timeout=self.reauth_timeout)
                return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_reauth_expiry",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        self.reauth_expiry = reauth_expiry

        return self._cache(callback=callback)

    @check_acls(['add:hook'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("add hook {hook_name} for {object_type}")
    def add_hook(self, object_type, hook_name, force=False, run_policies=True,
        callback=default_callback, _caller="API", **kwargs):
        """ Add hook. """
        if object_type not in self.object_types:
            msg = _("Invalid object type for this policy: {object_type}")
            msg = msg.format(object_type=object_type)
            return callback.error(msg)

        try:
            valid_hooks = config.auth_on_action_hooks[object_type]
        except Exception:
            valid_hooks = []

        if hook_name not in valid_hooks:
            msg = _("Unknown hook for this object type: {object_type}: {hook_name}")
            msg = msg.format(object_type=object_type, hook_name=hook_name)
            return callback.error(msg)

        if object_type in self.hooks:
            if hook_name in self.hooks[object_type]:
                msg = _("Hook already added for this object type: {object_type}: {hook_name}: {name}")
                msg = msg.format(object_type=object_type, hook_name=hook_name, name=self.name)
                return callback.error(msg)

        msg = _("Add hook '{hook_name}' for {object_type} to policy '{policy_name}'?: ")
        msg = msg.format(hook_name=hook_name,
                        object_type=object_type,
                        policy_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_hook",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        if not object_type in self.hooks:
            self.hooks[object_type] = []

        self.hooks[object_type].append(hook_name)

        # The hook is wanted again. So forget that it was removed by hand.
        if object_type in self.removed_hooks:
            if hook_name in self.removed_hooks[object_type]:
                self.removed_hooks[object_type].remove(hook_name)
            if not self.removed_hooks[object_type]:
                self.removed_hooks.pop(object_type)

        return self._cache(callback=callback)

    @check_acls(['remove:hook'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("remove hook {hook_name} of {object_type}")
    def remove_hook(self, object_type, hook_name, force=False,
        run_policies=True, callback=default_callback, _caller="API", **kwargs):
        """ Remove hook. """
        if object_type not in self.object_types:
            msg = _("Invalid object type for this policy: {object_type}")
            msg = msg.format(object_type=object_type)
            return callback.error(msg)

        if object_type in self.hooks:
            if hook_name not in self.hooks[object_type]:
                return callback.error(_("Hook not added for this object type."))

        msg = _("Remove hook '{hook_name}' for {object_type} from policy '{policy_name}'?: ")
        msg = msg.format(hook_name=hook_name,
                        object_type=object_type,
                        policy_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_hook",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        self.hooks[object_type].remove(hook_name)

        # Remember the removal. The admin decided that this hook is not
        # wanted, so update_hooks() must not add it again.
        if not object_type in self.removed_hooks:
            self.removed_hooks[object_type] = []
        if hook_name not in self.removed_hooks[object_type]:
            self.removed_hooks[object_type].append(hook_name)

        return self._cache(callback=callback)

    def get_missing_hooks(self):
        """ Get all registered hooks not added to this policy. """
        missing_hooks = {}
        for object_type in self.object_types:
            try:
                object_type_hooks = config.auth_on_action_hooks[object_type]
            except KeyError:
                continue
            if object_type in self.hooks:
                current_hooks = self.hooks[object_type]
            else:
                current_hooks = []
            if object_type in self.removed_hooks:
                removed_hooks = self.removed_hooks[object_type]
            else:
                removed_hooks = []
            for hook in object_type_hooks:
                if hook in current_hooks:
                    continue
                # Hooks the admin removed by hand stay removed.
                if hook in removed_hooks:
                    continue
                if object_type not in missing_hooks:
                    missing_hooks[object_type] = []
                missing_hooks[object_type].append(hook)
        return missing_hooks

    @check_acls(['add:hook'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("update hooks")
    def update_hooks(self, force=False, run_policies=True,
        callback=default_callback, _caller="API", **kwargs):
        """ Add hooks registered after the policy was added. """
        missing_hooks = self.get_missing_hooks()
        if not missing_hooks:
            msg = _("No new hooks to add.")
            return callback.ok(msg)

        hooks_list = []
        for object_type in missing_hooks:
            x_hooks = ",".join(missing_hooks[object_type])
            hooks_list.append(f"{object_type}:[{x_hooks}]")
        hooks_string = " ".join(hooks_list)

        msg = _("Add the following hooks to policy '{policy_name}': {hooks}: ")
        msg = msg.format(policy_name=self.name, hooks=hooks_string)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("update_hooks",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        hooks_added = 0
        for object_type in missing_hooks:
            for hook in missing_hooks[object_type]:
                # Policies are already run above and the ACL is checked by
                # this method.
                self.add_hook(object_type=object_type,
                            hook_name=hook,
                            force=True,
                            run_policies=False,
                            verify_acls=False,
                            callback=callback)
                hooks_added += 1

        msg = _("Hooks added: {hook_count}")
        msg = msg.format(hook_count=hooks_added)
        return callback.ok(msg)

    @check_acls(['add:whitelist'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("add whitelist entry {token_path} {role_path}")
    def add_whitelist(self, token_path=None, role_path=None, force=False,
        run_policies=True, callback=default_callback,
        _caller="API", **kwargs):
        """ Add token/role to whitelist. """
        if token_path is not None:
            if not "/" in token_path:
                msg = _("Invalid token path: {token_path}")
                msg = msg.format(token_path=token_path)
                return callback.error(msg)

            # Get token.
            token_user = token_path.split("/")[0]
            token_name = token_path.split("/")[1]
            o = backend.get_object(object_type="token",
                                    realm=config.realm,
                                    user=token_user,
                                    name=token_name)
            if not o:
                msg = _("Unknown token: {token_path}")
                msg = msg.format(token_path=token_path)
                return callback.error(msg)

        elif role_path is not None:
            o = backend.get_object(object_type="role",
                                    realm=config.realm,
                                    site=config.site,
                                    name=role_path)
            if not o:
                msg = _("Unknown role: {role_path}")
                msg = msg.format(role_path=role_path)
                return callback.error(msg)
        else:
            raise Exception(_("Need <token> or <role>."))

        try:
            whitelist = self.whitelist[o.type]
        except Exception:
            whitelist = []

        if o.uuid in whitelist:
            msg = _("{type_cap} already whitelisted.")
            msg = msg.format(type_cap=f"{o.type[0].upper()}{o.type[1:]}")
            return callback.error(msg)

        msg = _("The {object_type} is then exempt from the reauth. Whitelist {object_type} '{object_name}' in policy '{policy_name}'?: ")
        msg = msg.format(object_type=o.type,
                        object_name=token_path or role_path,
                        policy_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_whitelist",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        if not o.type in self.whitelist:
            self.whitelist[o.type] = []

        self.whitelist[o.type].append(o.uuid)

        return self._cache(callback=callback)

    @check_acls(['remove:whitelist'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("remove whitelist entry {token_path} {role_path}")
    def remove_whitelist(self, token_path=None, role_path=None, force=False,
        run_policies=True, callback=default_callback,
        _caller="API", **kwargs):
        """ Remove token/role to whitelist. """
        if token_path is not None:
            if not "/" in token_path:
                msg = _("Invalid token path: {token_path}")
                msg = msg.format(token_path=token_path)
                return callback.error(msg)

            # Get token.
            token_user = token_path.split("/")[0]
            token_name = token_path.split("/")[1]
            o = backend.get_object(object_type="token",
                                    realm=config.realm,
                                    user=token_user,
                                    name=token_name)
            if not o:
                msg = _("Unknown token: {token_path}")
                msg = msg.format(token_path=token_path)
                return callback.error(msg)

        elif role_path is not None:
            o = backend.get_object(object_type="role",
                                    realm=config.realm,
                                    site=config.site,
                                    name=role_path)
            if not o:
                msg = _("Unknown role: {role_path}")
                msg = msg.format(role_path=role_path)
                return callback.error(msg)
        else:
            raise Exception(_("Need <token> or <role>."))

        try:
            whitelist = self.whitelist[o.type]
        except Exception:
            whitelist = []

        if o.uuid not in whitelist:
            msg = _("{type_cap} not whitelisted.")
            msg = msg.format(type_cap=f"{o.type[0].upper()}{o.type[1:]}")
            return callback.error(msg)

        msg = _("Remove {object_type} '{object_name}' from whitelist of policy '{policy_name}'?: ")
        msg = msg.format(object_type=o.type,
                        object_name=token_path or role_path,
                        policy_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_whitelist",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        self.whitelist[o.type].remove(o.uuid)

        return self._cache(callback=callback)

    def _add(self, callback=default_callback, **kwargs):
        """ Add a policy. """
        missing_hooks = self.get_missing_hooks()
        for object_type in missing_hooks:
            for hook in missing_hooks[object_type]:
                self.add_hook(object_type=object_type,
                            hook_name=hook,
                            force=True,
                            verify_acls=False,
                            callback=callback)
        return callback.ok()

    def show_config(self, callback=default_callback, **kwargs):
        """ Show policy config. """
        if not self.verify_acl("view_public:object"):
            msg = denied_msg(self, "view_public:object")
            return callback.error(msg, exception=PermissionDenied)

        lines = []
        hooks = []
        removed_hooks = []
        if self.verify_acl("view:hooks") \
        or self.verify_acl("add:hook") \
        or self.verify_acl("remove:hook"):
           for object_type in self.hooks:
                x_hooks = []
                for hook in self.hooks[object_type]:
                    x_hooks.append(hook)
                hook_string = f"{object_type}:[{','.join(x_hooks)}]"
                hooks.append(hook_string)

           for object_type in self.removed_hooks:
                x_hooks = []
                for hook in self.removed_hooks[object_type]:
                    x_hooks.append(hook)
                hook_string = f"{object_type}:[{','.join(x_hooks)}]"
                removed_hooks.append(hook_string)

        lines.append(f'HOOKS="{",".join(hooks)}"')
        lines.append(f'REMOVED_HOOKS="{",".join(removed_hooks)}"')

        whitelist = []
        if self.verify_acl("view:whitelist") \
        or self.verify_acl("add:whitelist") \
        or self.verify_acl("remove:whitelist"):
           for object_type in self.whitelist:
                x_list = []
                for x_uuid in self.whitelist[object_type]:
                    x_oid = backend.get_oid(x_uuid, instance=True)
                    x_list.append(x_oid.read_oid)
                whitelist_string = f"{object_type}:[{','.join(x_list)}]"
                whitelist.append(whitelist_string)

        lines.append(f'WHITELIST="{",".join(whitelist)}"')

        reauth_timeout = "-"
        if self.verify_acl("view:reauth_timeout") \
        or self.verify_acl("edit:reauth_timeout"):
            reauth_timeout = self.reauth_timeout
        lines.append(f'REAUTH_TIMEOUT="{reauth_timeout}"')

        reauth_expiry = "-"
        if self.verify_acl("view:reauth_expiry") \
        or self.verify_acl("edit:reauth_expiry"):
            reauth_expiry = self.reauth_expiry
        lines.append(f'REAUTH_EXPIRY="{reauth_expiry}"')

        return Policy.show_config(self,
                                config_lines=lines,
                                callback=callback,
                                **kwargs)
    def show(self, **kwargs):
        """ Show policy details. """
        #if not self.verify_acl("view_public:object"):
        #    msg = _("Permission denied.")
        #    return callback.error(msg, exception=PermissionDenied)
        return self.show_config(**kwargs)

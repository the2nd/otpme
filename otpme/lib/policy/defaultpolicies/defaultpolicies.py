# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {__name__}")
        msg = msg.format(__name__=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import config
from otpme.lib.otpme_acl import denied_msg
from otpme.lib import backend
from otpme.lib import otpme_acl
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

POLICY_TYPE = "defaultpolicies"
BASE_POLICY_NAME = "default_policies"
REGISTER_BEFORE = []
#REGISTER_AFTER = []
REGISTER_AFTER = ['otpme.lib.classes']

read_acls =  []
write_acls =  []

read_value_acls = {
                "view"      : [
                            "default_policies",
                            ],
            }

write_value_acls = {
                "add"       : [
                            "default_policy",
                            ],
                "remove"    : [
                            "default_policy",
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
    'add_default_policy'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_default_policy',
                    'args'              : ['object_type', 'policy_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_default_policy'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_default_policy',
                    'args'              : ['object_type', 'policy_name'],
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
    policy_acl = f'policy:{POLICY_TYPE}'
    register_subtype_add_acl(policy_acl)
    register_subtype_del_acl(policy_acl)

def register_hooks():
    config.register_auth_on_action_hook("policy", "add_default_policy")
    config.register_auth_on_action_hook("policy", "remove_default_policy")
    config.register_auth_on_action_hook("policy", "show_config_parameters")

def register_policy_type():
    """ Register policy type. """
    config.register_sub_object_type("policy", POLICY_TYPE, version=1)

def register_policy_object():
    """ Registger policy object. """
    # Register policy as default policy for new objects.
    config.register_default_policy("site", BASE_POLICY_NAME)
    config.register_default_policy("unit", BASE_POLICY_NAME)
    call_methods = []
    # Get all registered default policies to add.
    for object_type in config.tree_object_types:
        for policy_name in config.get_default_policies(object_type):
            # Register base policy.
            method_kwargs = {
                        'add_default_policy' : {
                                            'object_type': object_type,
                                            'policy_name': policy_name,
                                            }
                        }
            call_methods.append((method_kwargs,))
    # Add policies.
    config.register_base_object(object_type="policy",
                                name=BASE_POLICY_NAME,
                                stype=POLICY_TYPE,
                                call_methods=call_methods,
                                pos=9999999)

class DefaultpoliciesPolicy(Policy):
    """ Class that implements OTPme policy inheritance. """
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
        self.hooks = {
                    'all'   : [
                            'add'
                            ],
                    }

        # A new object gets its default policies from the unit or site it
        # is added to (OTPmeObject.add_default_policies()). On any other
        # object this policy was accepted and did nothing.
        self.object_types = ['site', 'unit']

        #self.default_policies = {}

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
            'DEFAULT_POLICIES'  : {
                                            'var_name'      : 'default_policies',
                                            'type'          : dict,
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
                ('default_policies', 'policy', None, 'dict_lists'),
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
        return callback.ok()

    def check_permissions(self, callback=default_callback):
        for object_type in self.default_policies:
            for policy_uuid in self.default_policies[object_type]:
                if policy_uuid == self.uuid:
                    continue
                policy = backend.get_object(uuid=policy_uuid)
                if not policy:
                    continue
                if policy.check_permissions(callback=callback):
                    continue
                msg = _("Permission denied: {policy}")
                msg = msg.format(policy=policy.name)
                return callback.error(msg)
        return True

    def handle_hook(self, callback=default_callback, **kwargs):
        """ Handle policy hooks. """
        msg = _("This policy is handled by OTPmeObject().add().")
        return callback.error(msg)

    @check_acls(['add:default_policy'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("add default policy {policy_name} for {object_type}")
    def add_default_policy(self, object_type, policy_name, force=False,
        run_policies=True, callback=default_callback,
        _caller="API", **kwargs):
        """ Add default policy. """
        # Default policies can be set for every object type. Not
        # object_types, which says where this policy can be assigned.
        if object_type not in config.tree_object_types:
            msg = _("Invalid object type for this policy: {object_type}")
            msg = msg.format(object_type=object_type)
            return callback.error(msg)
        # Get policy by name.
        result = backend.search(attribute="name",
                                value=policy_name,
                                object_type="policy",
                                return_type="instance",
                                realm=config.realm,
                                site=config.site)
        if not result:
            msg = _("Unknown policy: {policy_name}")
            msg = msg.format(policy_name=policy_name)
            return callback.error(msg)

        policy = result[0]

        # Before asking anything: a policy the type cannot take is refused
        # anyway.
        if object_type not in policy.object_types:
            msg = _("Policy not valid for object type: {object_type}: {policy_name}")
            msg = msg.format(object_type=object_type, policy_name=policy.name)
            return callback.error(msg)

        if object_type in self.default_policies:
            if policy.uuid in self.default_policies[object_type]:
                msg = _("Policy already added for this object type.")
                return callback.error(msg)

        # A new object gets it without a check of rights, so whoever adds
        # it here needs what assigning it needs (as check_permissions()
        # asks when this policy is assigned). The base policies of a new
        # site come with verify_acls=False.
        if kwargs.get('verify_acls', True):
            if not policy.check_permissions(callback=callback):
                msg = _("Permission denied: {policy}")
                msg = msg.format(policy=policy.name)
                return callback.error(msg)

        msg = _("Add default policy '{default_policy}' for {object_type} to policy '{policy_name}'?: ")
        msg = msg.format(default_policy=policy_name,
                        object_type=object_type,
                        policy_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_default_policy",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        if object_type not in self.default_policies:
            self.default_policies[object_type] = []

        self.default_policies[object_type].append(policy.uuid)

        return self._cache(callback=callback)

    @check_acls(['remove:default_policy'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("remove default policy {policy_name} of {object_type}")
    def remove_default_policy(self, object_type, policy_name, force=False,
        run_policies=True, callback=default_callback,
        _caller="API", **kwargs):
        """ Remove default policy. """
        if object_type not in config.tree_object_types:
            msg = _("Invalid object type for this policy: {object_type}")
            msg = msg.format(object_type=object_type)
            return callback.error(msg)
        # Get policy by name.
        result = backend.search(attribute="name",
                                value=policy_name,
                                object_type="policy",
                                return_type="instance",
                                realm=config.realm,
                                site=config.site)
        if not result:
            msg = _("Unknown policy: {policy_name}")
            msg = msg.format(policy_name=policy_name)
            return callback.error(msg)

        policy = result[0]

        if policy.uuid not in self.default_policies.get(object_type, []):
            return callback.error(_("Policy not added for this object type."))

        # New objects would no longer get it.
        if policy.admin_only and kwargs.get('verify_acls', True):
            if not policy.check_permissions(callback=callback):
                return callback.error()

        msg = _("Remove default policy '{default_policy}' for {object_type} from policy '{policy_name}'?: ")
        msg = msg.format(default_policy=policy_name,
                        object_type=object_type,
                        policy_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_default_policy",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        self.default_policies[object_type].remove(policy.uuid)

        return self._cache(callback=callback)

    @object_lock(full_lock=True)
    def _add(self, callback=default_callback, **kwargs):
        """ Add a policy. """
        return callback.ok()

    def show_config(self, callback=default_callback, **kwargs):
        """ Show policy config. """
        if not self.verify_acl("view_public:object"):
            msg = denied_msg(self, "view_public:object")
            return callback.error(msg, exception=PermissionDenied)

        lines = []
        default_policies = []
        if self.verify_acl("view:default_policies") \
        or self.verify_acl("add:default_policy") \
        or self.verify_acl("remove:default_policy"):
            for object_type in self.default_policies:
                policies = []
                for policy_uuid in self.default_policies[object_type]:
                    policy = backend.get_object(uuid=policy_uuid)
                    if not policy:
                        continue
                    policies.append(policy.name)
                policy_string = f"{object_type}:[{','.join(policies)}]"
                default_policies.append(policy_string)
        lines.append(f'DEFAULT_POLICIES="{",".join(default_policies)}"')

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

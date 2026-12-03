# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time
import datetime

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
from otpme.lib import maintenance
from otpme.lib.humanize import units
from otpme.lib import multiprocessing
from otpme.lib.audit import audit_log
from otpme.lib.changelog import object_changelog
from otpme.lib.locking import object_lock
from otpme.lib.otpme_acl import check_acls
from otpme.lib.classes.policy import Policy
from otpme.lib.job.callback import JobCallback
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

POLICY_TYPE = "autodisable"
REGISTER_BEFORE = ['otpme.lib.policy.defaultpolicies.defaultpolicies']
REGISTER_AFTER = []

read_acls =  []
write_acls =  []

read_value_acls = {
                "view"      : [
                            "auto_disable",
                            "unused_disable",
                            ],
        }

write_value_acls = {
                "edit"      : [
                            "auto_disable",
                            "unused_disable",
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
    'auto_disable'   : {
            'default'    : {
                'exists'    : {
                    'method'            : '_change_auto_disable',
                    'args'              : ['auto_disable'],
                    'oargs'             : ['unused'],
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
    # Auto disable times for hostd.
    multiprocessing.register_shared_dict("auto_disable_policy_times")

def register_hooks():
    config.register_auth_on_action_hook("policy", "change_auto_disable")
    config.register_auth_on_action_hook("policy", "show_config_parameters")

def register_policy_type():
    """ Register policy type. """
    config.register_sub_object_type("policy", POLICY_TYPE, version=1)

def register_policy_object():
    """ Registger policy type. """
    # Register base policy.
    call_methods = [
                    ({'_change_auto_disable': {'auto_disable': '+1h'}},),
                ]
    config.register_base_object(object_type="policy",
                                name="auto_disable_hour",
                                stype=POLICY_TYPE,
                                call_methods=call_methods)
    # Register base policy.
    call_methods = [
                    ({'_change_auto_disable': {'auto_disable': '+1D'}},),
                ]
    config.register_base_object(object_type="policy",
                                name="auto_disable_day",
                                stype=POLICY_TYPE,
                                call_methods=call_methods)
    # Register base policy.
    call_methods = [
                    ({'_change_auto_disable': {'auto_disable': '+1W'}},),
                ]
    config.register_base_object(object_type="policy",
                                name="auto_disable_week",
                                stype=POLICY_TYPE,
                                call_methods=call_methods)
    # Register base policy.
    call_methods = [
                    ({'_change_auto_disable': {'auto_disable': '+1M'}},),
                ]
    config.register_base_object(object_type="policy",
                                name="auto_disable_month",
                                stype=POLICY_TYPE,
                                call_methods=call_methods)
    # Register base policy.
    call_methods = [
                    ({'_change_auto_disable': {'auto_disable': '+1Y'}},),
                ]
    config.register_base_object(object_type="policy",
                                name="auto_disable_year",
                                stype=POLICY_TYPE,
                                call_methods=call_methods)

class AutodisablePolicy(Policy):
    """ Class that implements OTPme auto disable policy. """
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
        # See check_permissions().
        self.admin_only = True

        self._acls = get_acls()
        self._value_acls = get_value_acls()
        self._default_acls = get_default_acls()
        self._recursive_default_acls = get_recursive_default_acls()

        # Set default values.
        self.hooks = {
                    'all'   : [
                            'exists',
                            'enable',
                            ],
                    }
        # Every object can be disabled. No realm, see Realm.add_policy().
        # No policy: one that switches itself off takes away what it
        # enforces, without anybody removing it. No script and no
        # password: they have no status, nothing that runs or reads one
        # would ask for it.
        self.object_types = [x for x in config.tree_object_types
                            if x not in ("realm", "policy", "script", "pass")]

        self._auto_disable = "+1M"
        self._unused_disable = False

        self._sub_sync_fields = {
                    'host'  : {
                        'trusted'  : [
                            "AUTO_DISABLE",
                            "UNUSED_DISABLE",
                            #"EXTENSIONS",
                            #"OBJECT_CLASSES",
                            ]
                        },
                    'node'  : {
                        'untrusted'  : [
                            "AUTO_DISABLE",
                            "UNUSED_DISABLE",
                            ]
                        },
                    }

    def _get_object_config(self):
        """ Merge policy config with config from parent class. """
        policy_config = {
            'AUTO_DISABLE'              : {
                                            'var_name'      : '_auto_disable',
                                            'type'          : str,
                                            'required'      : True,
                                        },
            'UNUSED_DISABLE'            : {
                                            'var_name'      : '_unused_disable',
                                            'type'          : bool,
                                            'required'      : True,
                                        },
            }

        # Use parent class method to merge policy configs.
        return Policy._get_object_config(self, policy_config=policy_config)

    def set_variables(self):
        """ Set instance variables. """
        # Run parent class method that may override default values with those
        # read from config.
        Policy.set_variables(self)

    def activate(self, hook_object, callback=default_callback):
        """ Activate policy by returning per object policy data """
        policy_add_time = time.time()
        policy_data = {
                    'policy_add_time'   : policy_add_time,
                    }
        # Clear hostd dict.
        try:
            multiprocessing.auto_disable_policy_times.pop(hook_object.uuid)
        except KeyError:
            pass
        disable_time = self.get_auto_disable_time(hook_object=hook_object,
                                                policy_add_time=policy_add_time,
                                                humanize=True)
        msg = _("Object disable time by policy: {policy_name}: {disable_time}")
        msg = msg.format(policy_name=self.name, disable_time=disable_time)
        callback.send(msg)
        return policy_data

    def test(self, force=False, verbose_level=0,
        _caller="API", callback=default_callback):
        """ Test the policy. """
        return callback.ok(self._auto_disable)

    def handle_hook(self, hook_object, hook_name, force=False,
        callback=default_callback, **kwargs):
        """ Handle policy hooks. """
        if hook_name == "exists":
            return self._check_auto_disable(hook_object, **kwargs)
        if hook_name != "enable":
            msg = _("Unknown policy hook: {hook_name}")
            msg = msg.format(hook_name=hook_name)
            return callback.error(msg, exception=self.policy_exception)
        if not hook_object.enabled and not force:
            msg = _("{object_type} disabled by policy.")
            msg = msg.format(object_type=hook_object.type)
            return callback.error(message=msg,
                                raise_exception=True,
                                exception=self.policy_exception)
        # If the object gets re-enabled we have to re-activate the policy.
        try:
            hook_object.update_policy(policy_name=self.name,
                                    verify_acls=False,
                                    callback=callback)
        except BackendUnavailable as e:
            msg, log_msg = _("Unable to update object policy: {e}", log=True)
            msg = msg.format(e=e)
            log_msg = log_msg.format(e=e)
            logger.warning(log_msg)
            callback.send(msg)
        except Exception as e:
            log_msg = _("Error updating object policy: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            logger.warning(log_msg)

    def verify_object(self, o, callback=default_callback):
        """ "Unused for" needs an object that keeps its last use. """
        if o.is_special_object():
            msg = _("{object_type} '{object_name}' is a base or internal object and is never auto-disabled.")
            msg = msg.format(object_type=o.type, object_name=o.name)
            return callback.error(msg)
        if self._unused_disable and not o.track_last_used:
            msg = _("{object_type} does not keep its last use, so -u of policy '{policy_name}' cannot apply to it.")
            msg = msg.format(object_type=o.type, policy_name=self.name)
            return callback.error(msg)
        return callback.ok()

    def get_auto_disable_time(self, hook_object, policy_add_time=None, humanize=False):
        check_time = None
        if self._unused_disable:
            check_time = hook_object.get_last_used_time()
        # Never used counts from when the policy was assigned, not from
        # 1970.
        if not check_time:
            check_time = policy_add_time
        disable_time = units.string2unixtime(self._auto_disable, check_time)
        if humanize:
            disable_time = datetime.datetime.fromtimestamp(disable_time)
            disable_time = disable_time.strftime('%d.%m.%Y %H:%M:%S')
        return disable_time

    def _check_auto_disable(self, hook_object, policy_add_time=None, **kwargs):
        """ Handle auto disable. """
        if not policy_add_time:
            return True
        # An assignment made before the type was taken out (a policy)
        # does nothing.
        if hook_object.type not in self.object_types:
            return True
        # Nor one made to a base or internal object, see
        # OTPmeObject.check_auto_disable().
        if hook_object.is_special_object():
            return True
        disable_time = self.get_auto_disable_time(hook_object=hook_object,
                                                policy_add_time=policy_add_time)
        now = time.time()
        if now >= disable_time:
            # An object of another site is disabled by its own site, and
            # counts as disabled here until that arrives, see
            # OTPmeObject.check_auto_disable().
            object_site = hook_object.get_site()
            if object_site is not None and object_site != config.site:
                hook_object._auto_disable_pending = True
                return True
            # The same while our site is in maintenance.
            if maintenance.is_active():
                hook_object._auto_disable_pending = True
                return True
            if hook_object.enabled:
                callback = JobCallback(name="auto_disable", client="auto_disable_policy")
                try:
                    # We are called from a policy hook. So we must not do
                    # any network stuff (e.g. node service shutdown).
                    # Written below: self_switch keeps Node.disable()
                    # from writing it as well.
                    # It says no without an exception. No policies: who
                    # assigned us decided it, and nobody is there now
                    # who could log in again (auth_on_action).
                    exception = "refused"
                    hook_object.disable(force=True, offline=True,
                                    self_switch=True,
                                    verify_acls=False,
                                    run_policies=False,
                                    callback=callback)
                    object_disabled = not hook_object._enabled
                    if object_disabled:
                        hook_object._write()
                except Exception as e:
                    exception = e
                    object_disabled = False
                # Its time is over, whether it could be written or not.
                if not object_disabled:
                    hook_object._auto_disable_pending = True
                if object_disabled:
                    log_msg = _("{object_type} disabled by policy: {policy_name}: {object_name}", log=True)[1]
                    log_msg = log_msg.format(object_type=hook_object.type,
                                            policy_name=self.name,
                                            object_name=hook_object.name)
                    logger.warning(log_msg)
                else:
                    log_msg = _("Cannot disable object by policy: {policy_name}: {object_path}: {e}", log=True)[1]
                    log_msg = log_msg.format(policy_name=self.name,
                                            object_path=hook_object.rel_path,
                                            e=exception)
                    logger.critical(log_msg)
                    return False
        return True

    def check_permissions(self, callback=default_callback):
        """ Only an admin may assign, remove or change it, and no ACL
        allows it to anybody else. It disables an object later, and so
        does a change of it for each object it is assigned to, whatever
        one may do with them. Removed or switched off, what was to end
        goes on. A new object gets it all the same, see admin_only. """
        if not config.auth_token or config.auth_token.is_admin():
            return True
        msg = _("You must be admin to assign, remove or change an auto-disable policy.")
        return callback.error(msg, exception=PermissionDenied)

    def enable(self, callback=default_callback, **kwargs):
        """ Enable policy. """
        if kwargs.get('verify_acls', True):
            if not self.check_permissions(callback=callback):
                return False
        return super().enable(callback=callback, **kwargs)

    def disable(self, callback=default_callback, **kwargs):
        """ Disable policy. """
        if kwargs.get('verify_acls', True):
            if not self.check_permissions(callback=callback):
                return False
        return super().disable(callback=callback, **kwargs)

    def delete(self, callback=default_callback, **kwargs):
        """ Delete policy. """
        if kwargs.get('verify_acls', True):
            if not self.check_permissions(callback=callback):
                return False
        return super().delete(callback=callback, **kwargs)

    @check_acls(['edit:auto_disable'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change auto disable to {auto_disable}")
    def _change_auto_disable(self, auto_disable, unused=False, force=False,
        run_policies=True, callback=default_callback,
        _caller="API", **kwargs):
        """ Change auto disable value. """
        # The base policies of a new site come with verify_acls=False.
        if kwargs.get('verify_acls', True):
            if not self.check_permissions(callback=callback):
                return False
        try:
            # Check if given date string is valid.
            units.string2unixtime(auto_disable, time.time())
        except Exception as e:
            msg = _("Invalid date string: {e}")
            msg = msg.format(e=e)
            return callback.error(msg)

        if unused:
            # A date does not depend on the last use.
            if not auto_disable.startswith("+"):
                msg = _("-u needs a relative time like +30D.")
                return callback.error(msg)
            # The objects it is assigned to have to keep their last use.
            not_tracked = []
            for object_type in self.object_types:
                assigned = backend.search(attribute="policy",
                                        value=self.uuid,
                                        object_type=object_type,
                                        return_type="instance")
                for x in assigned:
                    if x.track_last_used:
                        continue
                    not_tracked.append(f"{x.type}:{x.rel_path}")
            if not_tracked:
                msg = _("These do not keep their last use, -u cannot apply to them: {objects}")
                msg = msg.format(objects=", ".join(sorted(not_tracked)))
                return callback.error(msg)

        msg = _("Change auto disable of policy '{policy_name}' to '{auto_disable}'?: ")
        msg = msg.format(policy_name=self.name, auto_disable=auto_disable)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_auto_disable",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        self._auto_disable = auto_disable
        self._unused_disable = unused

        # Clear hostd dict.
        multiprocessing.auto_disable_policy_times.clear()

        return self._cache(callback=callback)

    @object_lock(full_lock=True)
    def _add(self, callback=default_callback, **kwargs):
        """ Add a policy """
        return callback.ok()

    def show_config(self, callback=default_callback, **kwargs):
        """ Show policy config. """
        if not self.verify_acl("view_public:object"):
            msg = denied_msg(self, "view_public:object")
            return callback.error(msg, exception=PermissionDenied)

        lines = []

        auto_disable = ""
        if self.verify_acl("view:auto_disable") \
        or self.verify_acl("edit:auto_disable"):
            auto_disable = self._auto_disable
        lines.append(f'AUTO_DISABLE="{auto_disable}"')

        unused_disable = ""
        if self.verify_acl("view:unused_disable") \
        or self.verify_acl("edit:unused_disable"):
            unused_disable = self._unused_disable
        lines.append(f'UNUSED_DISABLE="{unused_disable}"')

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

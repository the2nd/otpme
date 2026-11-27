# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import glob
import importlib

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {}")
        msg = msg.format(__name__)
        print(msg)
except Exception:
    pass

from otpme.lib.exceptions import *

register_done = False
registered_modules = []
_mod_deps_cache = {}

modules = [
	'otpme.lib.cli',
	'otpme.lib.classes',
    'otpme.lib.index',
	'otpme.lib.token',
	'otpme.lib.session',
	'otpme.lib.policy',
	'otpme.lib.resolver',
	'otpme.lib.encoding',
	'otpme.lib.encryption',
	'otpme.lib.compression',
	'otpme.lib.connections',
	'otpme.lib.extensions.ldif_handler',
	'otpme.lib.extensions',
	'otpme.lib.filetools',
	'otpme.lib.ldap.schema',
	'otpme.lib.ldap.server',
	'otpme.lib.multiprocessing',
	'otpme.lib.protocols',
	'otpme.lib.protocols.otpme_server',
	'otpme.lib.protocols.otpme_client',
	'otpme.lib.smartcard',
	'otpme.lib.daemon',
	'otpme.lib.cache',
	'otpme.lib.host',
	'otpme.lib.sotp',
	'otpme.lib.trash',
	# The command restore_object of mgmtd (otpme-tool restore -f).
	'otpme.lib.backup',
	'otpme.lib.deploy',
	'otpme.lib.inventory',
	'otpme.lib.classes.data_objects',
    ]

def dedup_modules(module_list):
    """ Remove duplicates from module list without changing the order.

    We must not use set() here. Its iteration order depends on the hash
    of the module names which python randomizes per process. This would
    make the registration order of modules without a dependency on each
    other random.
    """
    modules_deduped = []
    for x in module_list:
        if x in modules_deduped:
            continue
        modules_deduped.append(x)
    return modules_deduped

def load_mod_files():
    """ Return modules in register order. """
    from otpme.lib import config
    register_dir = os.path.join(config.otpme_lib_dir, "register")
    # Sort to get a stable order (glob() returns the directory order).
    mod_files = sorted(glob.glob(f"{register_dir}/*"))
    module_list = []
    for x in mod_files:
        if x.endswith(".py"):
            continue
        if x.endswith(".pyc"):
            continue
        if os.path.isdir(x):
            continue
        try:
            fd = open(x, "r")
            mod_name = fd.read().replace("\n", "")
        except Exception as e:
            msg = _("Failed to read register file: {}: {}")
            msg = msg.format(x, e)
            raise OTPmeException(msg) from e
        if mod_name in module_list:
            msg = _("Orphan module registration file: {} ({})")
            msg = msg.format(x, mod_name)
            raise OTPmeException(msg)
        module_list.append(mod_name)
    return module_list

def get_mod_deps(mod):
    from otpme.lib import config
    try:
        return _mod_deps_cache[mod]
    except KeyError:
        pass
    try:
        x_module = importlib.import_module(mod)
    except ModuleNotFoundError as e:
        log_msg = _("Not registering module: {mod}: {e}", log=True)[1]
        log_msg = log_msg.format(mod=mod, e=e)
        try:
            logger = config.logger
            logger.debug(log_msg)
        except Exception:
            print(log_msg)
        _mod_deps_cache[mod] = ([], [])
        return [], []
    REGISTER_BEFORE = "REGISTER_BEFORE"
    REGISTER_AFTER = "REGISTER_AFTER"
    try:
        before = getattr(x_module, REGISTER_BEFORE)
    except Exception:
        msg = _("Missing {} in module: {}")
        msg = msg.format(REGISTER_BEFORE, mod)
        raise OTPmeException(msg) from None
    try:
        after = getattr(x_module, REGISTER_AFTER)
    except Exception:
        msg = _("Missing {} in module: {}")
        msg = msg.format(REGISTER_AFTER, mod)
        raise OTPmeException(msg) from None
    after = expand_package_deps(after)
    _mod_deps_cache[mod] = (before, after)
    return before, after

def expand_package_deps(mod_list):
    """ Expand package modules to the modules they register.

    A package (e.g. otpme.lib.classes) registers the modules of its
    'modules' list. But it is marked as registered before its own
    register() has finished. So a nested registration that depends on
    the package via REGISTER_AFTER would not pull in the modules that
    are still pending. We add them here to get a correct order.
    """
    mods_expanded = []
    for x in mod_list:
        mods_expanded.append(x)
        try:
            x_module = importlib.import_module(x)
        except ModuleNotFoundError:
            continue
        try:
            x_modules = getattr(x_module, "modules")
        except AttributeError:
            continue
        # Make sure we got a module list and not some other attribute.
        if not isinstance(x_modules, list):
            continue
        for x_mod in x_modules:
            if x_mod in mods_expanded:
                continue
            mods_expanded.append(x_mod)
    return mods_expanded

def get_modules(_modules):
    """ Return all modules in register order. """
    module_list = list(modules)
    module_list += list(_modules)
    ordered_mods = sort_modules(module_list)
    return ordered_mods

def get_dep_tree(module_list, seen=None):
    """ Get modules dependency tree. """
    if seen is None:
        seen = []
    order_data = {}
    module_list = dedup_modules(module_list)
    for mod_name in module_list:
        if mod_name in seen:
            msg = _("Circular dependency detected: {}: {}")
            msg = msg.format(mod_name, seen)
            raise OTPmeException(msg)
        seen.append(mod_name)
        before, after = get_mod_deps(mod_name)
        order_data[mod_name] = {}
        order_data[mod_name]['before'] = before
        order_data[mod_name]['after'] = after
        before_order_data = get_dep_tree(before, seen)
        for x in before_order_data:
            order_data[x] = before_order_data[x]
        after_order_data = get_dep_tree(after, seen)
        for x in after_order_data:
            order_data[x] = after_order_data[x]
        seen.remove(mod_name)
    return order_data

def sort_modules(module_list):
    """ Return modules in register order. """
    from otpme.lib import stuff
    module_list = dedup_modules(module_list)
    order_data = get_dep_tree(module_list)
    ordered_mods = stuff.order_data_by_deps(order_data)
    return ordered_mods

def list_token_types():
    """ Return list with all installed token types. """
    from otpme.lib import config
    tokens = []
    for i in os.listdir(config.token_dir):
        t_dir = os.path.join(config.token_dir, i)
        t_file = os.path.join(t_dir, f"{i}.py")
        if os.path.isfile(t_file):
            tokens.append(i)
    return tokens

def list_policy_types():
    """ Return list with all supported policy types. """
    from otpme.lib import config
    policies = []
    for i in os.listdir(config.policy_dir):
        p_dir = os.path.join(config.policy_dir, i)
        p_file = os.path.join(p_dir, f"{i}.py")
        if os.path.isfile(p_file):
            policies.append(i)
    return policies

def list_resolver_types():
    """ Return list with all supported resolver types. """
    from otpme.lib import config
    resolver = []
    for i in os.listdir(config.resolver_dir):
        p_dir = os.path.join(config.resolver_dir, i)
        p_file = os.path.join(p_dir, f"{i}.py")
        if os.path.isfile(p_file):
            resolver.append(i)
    return resolver

def remember_module(module):
    """ Register module. """
    global registered_modules
    if module in registered_modules:
        return
    registered_modules.append(module)

def register_module(mod, ignore_deps=False):
    if not ignore_deps:
        after = get_mod_deps(mod)[1]
        for x in after:
            register_module(x)
    _register_module(mod)

def _register_module(mod):
    """ Register module. """
    from otpme.lib import config
    if mod in registered_modules:
        return
    if config.debug_level("module_loading") > 0:
        msg, log_msg = _("Registering module: {mod}", log=True)
        msg = msg.format(mod=mod)
        log_msg = log_msg.format(mod=mod)
        try:
            logger = config.logger
            logger.debug(log_msg)
        except Exception:
            print(log_msg)
    #register_str = f"from {mod} import register;register()"
    #code = compile(register_str, '<string>', 'exec')
    #exec code
    try:
        x_module = importlib.import_module(mod)
    except ModuleNotFoundError as e:
        log_msg = _("Not registering module: {mod}: {e}", log=True)[1]
        log_msg = log_msg.format(mod=mod, e=e)
        try:
            logger = config.logger
            logger.debug(log_msg)
        except Exception:
            print(log_msg)
        return
    remember_module(x_module.__name__)
    try:
        x_method = getattr(x_module, "register")
    except Exception as e:
        msg = _("Unable to register module: {}: {}")
        msg = msg.format(mod, e)
        raise ImportError(msg) from e
    x_method()

def _register_modules(mod_list, ignore_deps=False):
    """ Register given modules. """
    if not ignore_deps:
        mod_list = sort_modules(mod_list)
    for x in mod_list:
        _register_module(x)

def register_modules():
    """ Register modules. """
    from otpme.lib import cache
    from otpme.lib import config
    global register_done
    if register_done:
        return
    # Register modules from directory.
    mod_list = load_mod_files()
    mods = get_modules(mod_list)
    for x in mods:
        _register_module(x)
    ## Register child class modules.
    #register_token_modules()
    #register_policy_modules()
    #register_resolver_modules()
    # Handle post object registration stuff.
    config.handle_post_object_registration()
    # Handle post base object registration stuff.
    config.handle_post_base_object_registration()
    # Remember register status.
    register_done = True
    # The backend may be up already, with index classes only for the
    # object types known then.
    from otpme.lib.backends.file import index
    index.add_classes()
    # Init cache.
    cache.init()

# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" Software bundles: the packages a user or a host needs.

A bundle holds packages (see sw_packages.py for the form of an entry),
may take in other bundles, and names the users and hosts it is for. A
deploy job then installs on a host what the bundles of a user or of the
host itself say (otpme-deploy add --arg users=... / --arg
host_bundles=yes sw_mgmt install). The node resolves the bundles into
one list of packages when the job is added, so the signature of the job
covers what the host installs.

Bundles, and what they hold, stay in one site: a bundle takes in only
bundles, users and hosts of its own site.
"""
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
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import sw_packages
from otpme.lib.audit import audit_log
from otpme.lib.changelog import object_changelog
from otpme.lib.locking import object_lock
from otpme.lib.otpme_acl import check_acls
from otpme.lib.otpme_acl import denied_msg
from otpme.lib.job.callback import JobCallback
from otpme.lib.typing import match_class_typing
from otpme.lib.classes.otpme_object import OTPmeObject
from otpme.lib.classes.otpme_object import uuid_orphans
from otpme.lib.classes.otpme_object import name_len_setter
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

DEFAULT_UNIT = "swbundles"
REGISTER_BEFORE = []
REGISTER_AFTER = ["otpme.lib.classes.site"]

read_acls = []
write_acls = []

read_value_acls = {
                    "view"      : [
                                    "packages",
                                    "bundles",
                                    "users",
                                    "hosts",
                                ],
            }

write_value_acls = {
                    "add"       : [
                                    "package",
                                    "bundle",
                                    "user",
                                    "host",
                                ],
                    "remove"    : [
                                    "package",
                                    "bundle",
                                    "user",
                                    "host",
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
    'add_package'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_package',
                    'args'              : ['package'],
                    'oargs'             : ['os_name', 'os_version'],
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_package'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_package',
                    'args'              : ['package'],
                    'oargs'             : ['os_name', 'os_version'],
                    'job_type'          : 'process',
                    },
                },
            },
    'list_packages'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_packages',
                    'oargs'             : ['recursive'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'add_bundle'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_bundle',
                    'args'              : ['bundle_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_bundle'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_bundle',
                    'args'              : ['bundle_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'list_bundles'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_bundles',
                    'oargs'             : ['recursive'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'add_user'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_user',
                    'args'              : ['user_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_user'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_user',
                    'args'              : ['user_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'list_users'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_users',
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
    'add_host'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'add_host',
                    'args'              : ['host_name'],
                    'oargs'             : ['auto_remove'],
                    'job_type'          : 'process',
                    },
                },
            },
    'remove_host'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_host',
                    'args'              : ['host_name'],
                    'job_type'          : 'process',
                    },
                },
            },
    'list_hosts'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'list_hosts',
                    'job_type'          : 'thread',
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
                    'method'            : cli.show_getter("swbundle"),
                    'args'              : ['realm'],
                    'oargs'              : [
                                        'max_len',
                                        'show_all',
                                        'output_fields',
                                        'search_regex',
                                        'sort_by',
                                        'reverse',
                                        'header',
                                        'csv',
                                        'csv_sep',
                                        'realm',
                                        'site',
                                        'max_policies',
                                        'limit',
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
                    'method'            : cli.list_getter("swbundle"),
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
                    'method'            : cli.list_getter("swbundle"),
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
    config_params = config.get_config_parameters("swbundle")
    if split:
        x_read_acls = result[0]['view']
        x_set_acls = result[1]['set']
    else:
        x_read_acls = result['view']
        x_set_acls = result['set']
    for x in config_params:
        acl = f"config:{x}"
        x_read_acls.append(acl)
        x_set_acls.append(acl)
    return result

def get_default_acls(**kwargs):
    acls = _get_default_acls(default_acls, **kwargs)
    acls += config.get_default_acls("swbundle")
    return acls

def get_recursive_default_acls(**kwargs):
    acls = _get_recursive_default_acls(recursive_default_acls, **kwargs)
    acls += config.get_recursive_default_acls("swbundle")
    return acls

def get_member_bundles(member_type, member_uuid):
    """ The bundles that name the given user or host. Through the index,
    so the user or host is not touched. """
    return backend.search(object_type="swbundle",
                        attribute=member_type,
                        value=member_uuid,
                        return_type="instance")

def get_member_bundle_names(member_type, member_uuid):
    """ The names of the bundles of a user or host, for show. A bundle of
    another site gets its site in front (it can only name members of its
    own site, so that is a member that moved). """
    names = []
    for x_bundle in get_member_bundles(member_type, member_uuid):
        x_name = x_bundle.name
        if x_bundle.site != config.site:
            x_name = f"{x_bundle.site}/{x_name}"
        names.append(x_name)
    return sorted(names)

def get_parent_bundles(bundle_uuid):
    """ The UUIDs of the bundles that take in the given one. """
    return backend.search(object_type="swbundle",
                        attribute="inherit",
                        value=bundle_uuid,
                        return_type="uuid")

def resolve_packages(bundles, verify_acls=True):
    """ The packages of the given bundles and of the bundles they take
    in, as one list (see sw_packages.merge_packages()).

    With <verify_acls> the caller has to be allowed to see the packages
    of every bundle that adds to the list: the job installs them in the
    name of the caller. """
    entries = []
    seen = []
    check_bundles = list(bundles)
    while check_bundles:
        x_bundle = check_bundles.pop(0)
        if x_bundle.uuid in seen:
            continue
        seen.append(x_bundle.uuid)
        if verify_acls and not x_bundle.verify_acl("view:packages"):
            msg = denied_msg(x_bundle, "view:packages")
            raise PermissionDenied(msg)
        if not x_bundle.enabled:
            log_msg = _("Ignoring disabled software bundle: {bundle}", log=True)[1]
            log_msg = log_msg.format(bundle=x_bundle.name)
            logger.info(log_msg)
            continue
        entries += x_bundle.packages
        for x_uuid in x_bundle.inherits:
            y_bundle = backend.get_object(object_type="swbundle", uuid=x_uuid)
            if not y_bundle:
                continue
            check_bundles.append(y_bundle)
    return sw_packages.merge_packages(entries)

def check_available(entry, callback=default_callback):
    """ Say whether the package lists of our reference hosts have the
    package (and the version) of the entry. Only says it: a package may
    come from a repo no reference host has, so it is added anyway. """
    from otpme.lib import inventory
    name, version, system = sw_packages.split_package(entry)
    if system is None:
        os_version_pattern = "*"
    elif "-" in system:
        os_version_pattern = system
    else:
        os_version_pattern = f"{system}-*"
    os_packages_list = inventory.get_all_os_packages(os_version=os_version_pattern)
    if not os_packages_list:
        msg = _("No package lists for {system} (see reference_hosts), cannot check package: {package}")
        msg = msg.format(system=system or "*", package=name)
        callback.send(msg)
        return False
    candidates = []
    for x_os_packages in os_packages_list:
        x_version = x_os_packages.packages.get(name)
        if x_version is None:
            continue
        if version is None or x_version == version:
            return True
        candidates.append(f"{x_version} ({x_os_packages.os_version})")
    if not candidates:
        msg = _("Package not available for {system}: {package}")
        msg = msg.format(system=system or "*", package=name)
        callback.send(msg)
        return False
    msg = _("Version {version} of package {package} is not available, available: {candidates}")
    msg = msg.format(version=version, package=name,
                    candidates=", ".join(sorted(set(candidates))))
    callback.send(msg)
    return False

def get_bundle_object(bundle):
    """ The bundle of the given name, of our own site. A user or host is
    added to the bundle object itself, and an object of another site is
    only synced in here. "<site>/<name>" is taken as well, because that
    is how the getter shows it, but the site has to be ours. """
    bundle_site = config.site
    bundle_name = bundle
    if "/" in bundle:
        bundle_site, bundle_name = bundle.split("/", 1)
        if bundle_site != config.site:
            msg = _("Software bundle must be one of this site: {bundle}")
            msg = msg.format(bundle=bundle)
            raise ValueError(msg)
    result = backend.search(object_type="swbundle",
                            attribute="name",
                            value=bundle_name,
                            realm=config.realm,
                            site=bundle_site,
                            return_type="instance")
    if not result:
        msg = _("Unknown software bundle: {bundle}")
        msg = msg.format(bundle=bundle)
        raise ValueError(msg)
    return result[0]

def get_bundles_setter(member_type):
    """ The setter of user_sw_bundles / host_sw_bundles.

    Every user (host) added below the object is added to these bundles,
    and that happens without an ACL check (User.add(), Host.add()). So
    the permission to add users (hosts) to a bundle is checked here, or
    setting the parameter would be a way to add them to any bundle.

    On removal (<delete>) there is no check, and a UUID is taken as it
    is: a bundle that is gone has no name (remove_orphans() comes this
    way too). """
    acl = f"add:{member_type}"
    def bundles_setter(bundles, delete=False, **kwargs):
        if isinstance(bundles, str):
            bundles = bundles.split(",")
        bundle_uuids = []
        for x_bundle in bundles:
            x_bundle = x_bundle.strip()
            if not x_bundle:
                continue
            if delete and stuff.is_uuid(x_bundle):
                bundle_uuids.append(x_bundle)
                continue
            bundle = get_bundle_object(x_bundle)
            if not delete and not bundle.verify_acl(acl):
                msg = denied_msg(bundle, acl)
                raise PermissionDenied(msg)
            if bundle.uuid in bundle_uuids:
                continue
            bundle_uuids.append(bundle.uuid)
        return bundle_uuids
    return bundles_setter

def bundles_getter(bundle_uuids, **kwargs):
    """ The names of the bundles, the UUID of one that is gone. """
    if isinstance(bundle_uuids, str):
        bundle_uuids = bundle_uuids.split(",")
    bundle_names = []
    for x_uuid in bundle_uuids:
        result = backend.search(object_type="swbundle",
                                attribute="uuid",
                                value=x_uuid,
                                return_type="instance")
        if not result:
            bundle_names.append(x_uuid)
            continue
        bundle_names.append(f"{result[0].site}/{result[0].name}")
    return bundle_names

def add_to_default_bundles(member, member_type, callback=default_callback):
    """ Add a new user or host to the bundles of user_sw_bundles /
    host_sw_bundles, as its unit (or the site) says. Without an ACL
    check: that was done when the parameter was set. """
    parameter = f"{member_type}_sw_bundles"
    try:
        bundle_uuids = member.get_config_parameter(parameter,
                                                apply_getter=False)
    except Exception:
        bundle_uuids = None
    if not bundle_uuids:
        return True
    for x_uuid in bundle_uuids:
        bundle = backend.get_object(object_type="swbundle", uuid=x_uuid)
        if not bundle:
            continue
        member_uuids = getattr(bundle, f"{member_type}s")
        if member.uuid in member_uuids:
            continue
        add_method = getattr(bundle, f"add_{member_type}")
        kwargs = {f"{member_type}_uuid": member.uuid}
        add_method(force=True,
                verify_acls=False,
                run_policies=False,
                callback=callback,
                **kwargs)
        bundle._cache(callback=callback)
    return True

def remove_from_bundles(member, member_type, callback=default_callback):
    """ Take a user or host that is deleted out of its bundles. """
    for x_bundle in get_member_bundles(member_type, member.uuid):
        remove_method = getattr(x_bundle, f"remove_{member_type}")
        kwargs = {f"{member_type}_uuid": member.uuid}
        remove_method(force=True,
                    verify_acls=False,
                    run_policies=False,
                    callback=callback,
                    **kwargs)
        x_bundle._cache(callback=callback)
    return True

def register():
    register_oid()
    config.register_config_parameter(name="max_swbundle_name_len",
                                    ctype=int,
                                    default_value=64,
                                    setter=name_len_setter,
                                    object_types=['site', 'unit'])
    # The bundles new users / hosts below the site or unit are added to.
    config.register_config_parameter(name="user_sw_bundles",
                                    ctype=list,
                                    setter=get_bundles_setter("user"),
                                    getter=bundles_getter,
                                    orphans=uuid_orphans,
                                    allow_empty=True,
                                    object_types=['site', 'unit'])
    config.register_config_parameter(name="host_sw_bundles",
                                    ctype=list,
                                    setter=get_bundles_setter("host"),
                                    getter=bundles_getter,
                                    orphans=uuid_orphans,
                                    allow_empty=True,
                                    object_types=['site', 'unit'])
    register_hooks()
    register_backend()
    register_object_unit()
    register_sync_settings()
    register_commands("swbundle", commands)
    config.register_recursive_default_acl("site", "+swbundle")
    config.register_default_acl("unit", "+swbundle")
    config.register_recursive_default_acl("unit", "+swbundle")
    # Who and what a bundle is for, and the bundles it takes in. Only
    # read on the site of the bundle (deploy, show, delete).
    bundle_types = ["swbundle"]
    # For the table, which reads the index only.
    config.register_index_attribute("package", sync=[],
                                    object_types=bundle_types)
    config.register_index_attribute("user", sync=[],
                                    object_types=bundle_types)
    config.register_index_attribute("host", sync=[],
                                    object_types=bundle_types)
    config.register_index_attribute("inherit", sync=[],
                                    object_types=bundle_types)

def register_hooks():
    config.register_auth_on_action_hook("swbundle", "add_package")
    config.register_auth_on_action_hook("swbundle", "remove_package")
    config.register_auth_on_action_hook("swbundle", "add_bundle")
    config.register_auth_on_action_hook("swbundle", "remove_bundle")
    config.register_auth_on_action_hook("swbundle", "add_user")
    config.register_auth_on_action_hook("swbundle", "remove_user")
    # Run by the member methods of OTPmeObject.
    config.register_auth_on_action_hook("swbundle", "add_host")
    config.register_auth_on_action_hook("swbundle", "remove_host")

def register_object_unit():
    """ Register default unit for this object type. """
    config.register_base_object("unit", DEFAULT_UNIT)
    config.register_default_unit("swbundle", DEFAULT_UNIT)

def register_oid():
    full_oid_schema = [ 'realm', 'site', 'unit', 'name' ]
    read_oid_schema = [ 'realm', 'site', 'name' ]
    # OID regex stuff.
    unit_path_re = oid.object_regex['unit']['path']
    realm_name_re = oid.object_regex['realm']['name']
    site_name_re = oid.object_regex['site']['name']
    unit_name_re = oid.object_regex['unit']['name']
    swbundle_name_re = '([0-9a-z]([0-9a-z_.-]*[0-9a-z]){0,})'
    swbundle_path_re = f'{unit_path_re}[/]{swbundle_name_re}'
    # An OID is not a path, see accessgroup.py: no leading slash, and
    # the unit part is optional because the read OID has none.
    swbundle_oid_re = (f'swbundle[|]{realm_name_re}[/]{site_name_re}'
                    f'([/]{unit_name_re})*[/]{swbundle_name_re}')
    oid.register_oid_schema(object_type="swbundle",
                            full_schema=full_oid_schema,
                            read_schema=read_oid_schema,
                            name_regex=swbundle_name_re,
                            path_regex=swbundle_path_re,
                            oid_regex=swbundle_oid_re)
    # Everything after realm and site: the unit can be a sub unit.
    rel_path_getter = lambda x: x[2:]
    oid.register_rel_path_getter(object_type="swbundle",
                                getter=rel_path_getter)

def register_sync_settings():
    """ Register sync settings. """
    # Hosts get no bundles: the node resolves them into the job.
    config.register_object_sync(host_type="node", object_type="swbundle")

def register_backend():
    """ Register object for the file backend. """
    swbundle_dir_extension = "swbundle"
    def path_getter(swbundle_oid, swbundle_uuid):
        return backend.config_path_getter(swbundle_oid, swbundle_dir_extension)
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
                ]
        return backend.rebuild_object_index("swbundle", objects, after)
    # Register object to config.
    config.register_object_type(object_type="swbundle",
                            version=2,
                            tree_object=True,
                            uniq_name=True,
                            add_after=["host", "user"],
                            sync_after=["user", "host"],
                            object_cache=1024,
                            cache_region="tree_object",
                            backup_attributes=['realm', 'site', 'name'])
    # Register object to backend.
    class_getter = lambda: Swbundle
    backend.register_object_type(object_type="swbundle",
                                dir_name_extension=swbundle_dir_extension,
                                class_getter=class_getter,
                                index_rebuild_func=index_rebuild,
                                path_getter=path_getter)

@match_class_typing
class Swbundle(OTPmeObject):
    """ Class that implements OTPme software bundle object. """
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
        # Set our type (used in parent class).
        self.type = "swbundle"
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

        # <name>[=<version>][@<system>], see sw_packages.py.
        self.packages = []
        # Users and hosts the bundle is for.
        self.users = []
        self.hosts = []
        # The bundles whose packages we take in.
        self.inherits = []

        # Bundles should not inherit ACLs by default.
        self.acl_inheritance_enabled = False

        self._sync_fields = {
                    'node'  : {
                        'untrusted'  : [
                            "EXTENSIONS",
                            "OBJECT_CLASSES",
                            "EXTENSION_ATTRIBUTES",
                            ]
                        },
                    }

    def _set_name(self, name: str):
        """ Set object name. Bundle names are lower case. """
        self.name = str(name).lower()

    def set_variables(self):
        """ Set instance variables. """
        return True

    def upgrade_to_2(self, object_config):
        """ Version 2: the info has purposes, see upgrade_info_config(). """
        self.upgrade_info_config(object_config)

    def downgrade_to_1(self, object_config):
        """ A peer of version 1 knows no purposes of the info. """
        self.downgrade_info_config(object_config)

    def _get_object_config(self, **kwargs):
        """ Get object config dict. """
        object_config = {
                        'PACKAGES'                  : {
                                                        'var_name'  : 'packages',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'USERS'                     : {
                                                        'var_name'  : 'users',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'HOSTS'                     : {
                                                        'var_name'  : 'hosts',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'INHERITS'                  : {
                                                        'var_name'  : 'inherits',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },
                        }

        return object_config

    def get_bundle(self, bundle_name: str,
        callback: JobCallback=default_callback):
        """ The bundle of the given name on our site. """
        result = backend.search(object_type="swbundle",
                                attribute="name",
                                value=bundle_name,
                                realm=self.realm,
                                site=self.site,
                                return_type="instance")
        if not result:
            msg = _("Unknown software bundle: {bundle}")
            msg = msg.format(bundle=bundle_name)
            return callback.error(msg)
        return result[0]

    def get_inherited_bundles(self, recursive: bool=False):
        """ The UUIDs of the bundles this one takes in. Every bundle is
        taken once, also when one comes round again. """
        inherited = []
        check_uuids = list(self.inherits)
        while check_uuids:
            x_uuid = check_uuids.pop(0)
            if x_uuid == self.uuid:
                continue
            if x_uuid in inherited:
                continue
            inherited.append(x_uuid)
            if not recursive:
                continue
            x_bundle = backend.get_object(object_type="swbundle",
                                        uuid=x_uuid)
            if not x_bundle:
                continue
            check_uuids += x_bundle.inherits
        return inherited

    def get_package_entry(self, package: str,
        os_name: Union[str,None]=None,
        os_version: Union[str,None]=None):
        """ The entry for <package> ("name" or "name=version") from
        --os and --os-version. Raises ValueError. """
        if "@" in package:
            msg = _("Give the system with --os or --os-version: {package}")
            msg = msg.format(package=package)
            raise ValueError(msg)
        system = sw_packages.get_system(os_name=os_name,
                                        os_version=os_version)
        name, version, _system = sw_packages.split_package(package)
        return sw_packages.join_package(name, version, system)

    @check_acls(['add:package'])
    @object_lock()
    @audit_log()
    @object_changelog("add package {package}")
    def add_package(
        self,
        package: str,
        os_name: Union[str,None]=None,
        os_version: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add a package to the bundle, for every system or only for
        --os / --os-version. """
        try:
            entry = self.get_package_entry(package,
                                        os_name=os_name,
                                        os_version=os_version)
        except ValueError as e:
            return callback.error(str(e))

        if entry in self.packages:
            msg = _("Package is already in software bundle: {package}")
            msg = msg.format(package=entry)
            return callback.error(msg)

        # One entry per package and system: two versions of a package for
        # one system say two things.
        entry_key = sw_packages.package_key(entry)
        for x_entry in self.packages:
            if sw_packages.package_key(x_entry) != entry_key:
                continue
            msg = _("Software bundle has the package already as {entry}, remove it first.")
            msg = msg.format(entry=x_entry)
            return callback.error(msg)

        msg = _("Add package '{package}' to software bundle '{bundle}'?: ")
        msg = msg.format(package=entry, bundle=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_package",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        # Says it, but adds the package anyway: it may come from a repo
        # our reference hosts do not have.
        check_available(entry, callback=callback)

        self.packages.append(entry)
        self.add_index('package', entry)
        return self._cache(callback=callback)

    @check_acls(['remove:package'])
    @object_lock()
    @audit_log()
    @object_changelog("remove package {package}")
    def remove_package(
        self,
        package: str,
        os_name: Union[str,None]=None,
        os_version: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Remove a package from the bundle. Without a version the entry
        of the package for that system goes, whatever its version. """
        try:
            entry = self.get_package_entry(package,
                                        os_name=os_name,
                                        os_version=os_version)
        except ValueError as e:
            return callback.error(str(e))

        remove_entry = None
        if entry in self.packages:
            remove_entry = entry
        else:
            name, version, system = sw_packages.split_package(entry)
            if version is None:
                for x_entry in self.packages:
                    if sw_packages.package_key(x_entry) == (name, system):
                        remove_entry = x_entry
                        break
        if remove_entry is None:
            msg = _("Package is not in software bundle: {package}")
            msg = msg.format(package=entry)
            return callback.error(msg)

        msg = _("Remove package '{package}' from software bundle '{bundle}'?: ")
        msg = msg.format(package=remove_entry, bundle=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_package",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        self.packages.remove(remove_entry)
        self.del_index('package', remove_entry)
        return self._cache(callback=callback)

    def list_packages(
        self,
        recursive: bool=False,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ The packages of the bundle, with -r also those of the bundles
        it takes in. """
        if not self.verify_acl("view:packages"):
            msg = denied_msg(self, "view:packages")
            return callback.error(msg, exception=PermissionDenied)
        if recursive:
            try:
                result = resolve_packages([self])
            except (PermissionDenied, ValueError) as e:
                return callback.error(str(e))
        else:
            result = list(self.packages)
        result.sort()
        if _caller == "CLIENT":
            result = "\n".join(result)
        return callback.ok(result)

    @check_acls(['add:bundle'])
    @object_lock()
    @audit_log()
    @object_changelog("add bundle {bundle_name}")
    def add_bundle(
        self,
        bundle_name: str,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Take in the packages of the given bundle. """
        bundle = self.get_bundle(bundle_name, callback=callback)
        if not bundle:
            return bundle

        if bundle.uuid in self.inherits:
            msg = _("Software bundle is already a member: {bundle}")
            msg = msg.format(bundle=bundle_name)
            return callback.error(msg)

        if bundle.uuid == self.uuid \
        or self.uuid in bundle.get_inherited_bundles(recursive=True):
            msg = _("Software bundle would take in itself: {bundle}")
            msg = msg.format(bundle=bundle_name)
            return callback.error(msg)

        msg = _("Add software bundle '{member}' to software bundle '{bundle}'?: ")
        msg = msg.format(member=bundle_name, bundle=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_bundle",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        self.inherits.append(bundle.uuid)
        self.add_index('inherit', bundle.uuid)
        return self._cache(callback=callback)

    @check_acls(['remove:bundle'])
    @object_lock()
    @audit_log()
    @object_changelog("remove bundle {bundle_name}")
    def remove_bundle(
        self,
        bundle_name: str,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Stop taking in the given bundle. A UUID takes out a bundle
        that is gone. """
        if bundle_name in self.inherits:
            bundle_uuid = bundle_name
        else:
            bundle = self.get_bundle(bundle_name, callback=callback)
            if not bundle:
                return bundle
            bundle_uuid = bundle.uuid

        if bundle_uuid not in self.inherits:
            msg = _("Software bundle is not a member: {bundle}")
            msg = msg.format(bundle=bundle_name)
            return callback.error(msg)

        msg = _("Remove software bundle '{member}' from software bundle '{bundle}'?: ")
        msg = msg.format(member=bundle_name, bundle=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_bundle",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        self.inherits.remove(bundle_uuid)
        self.del_index('inherit', bundle_uuid)
        return self._cache(callback=callback)

    def list_bundles(
        self,
        recursive: bool=False,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ The bundles this one takes in. """
        if not self.verify_acl("view:bundles"):
            msg = denied_msg(self, "view:bundles")
            return callback.error(msg, exception=PermissionDenied)
        result = []
        for x_uuid in self.get_inherited_bundles(recursive=recursive):
            x_oid = backend.get_oid(uuid=x_uuid,
                                    object_type="swbundle",
                                    instance=True)
            # Show the UUID of a bundle that is gone instead of hiding it.
            if not x_oid:
                result.append(x_uuid)
                continue
            result.append(x_oid.name)
        result.sort()
        if _caller == "CLIENT":
            result = "\n".join(result)
        return callback.ok(result)

    def get_member(self, member_type: str, member_name: str,
        callback: JobCallback=default_callback):
        """ The user or host of the given name, of our site. Names of
        both are unique in the realm. """
        result = backend.search(object_type=member_type,
                                attribute="name",
                                value=member_name,
                                realm=self.realm,
                                return_type="instance")
        if not result:
            if member_type == "user":
                msg = _("Unknown user: {name}")
            else:
                msg = _("Host does not exist: {host_name}")
            msg = msg.format(name=member_name, host_name=member_name)
            return callback.error(msg)
        member = result[0]
        if member.site != self.site:
            msg = _("Object of another site cannot be added: {name}")
            msg = msg.format(name=member_name)
            return callback.error(msg)
        return member

    @check_acls(['add:user'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("add user {user_name}")
    def add_user(
        self,
        user_name: Union[str,None]=None,
        user_uuid: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add a user to the bundle. """
        if not user_uuid:
            user = self.get_member("user", user_name, callback=callback)
            if not user:
                return user
            user_uuid = user.uuid

        if user_uuid in self.users:
            msg = _("User is already assigned to {obj_type} '{obj_name}'.")
            msg = msg.format(obj_type=self.type, obj_name=self.name)
            return callback.error(msg)

        msg = _("Add user '{user_name}' to software bundle '{bundle}'?: ")
        msg = msg.format(user_name=user_name or user_uuid, bundle=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_user",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        self.users.append(user_uuid)
        self.add_index("user", user_uuid)
        return self._cache(callback=callback)

    @check_acls(['remove:user'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("remove user {user_name}")
    def remove_user(
        self,
        user_name: Union[str,None]=None,
        user_uuid: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Remove a user from the bundle. A UUID takes out a user that
        is gone. """
        user_label = user_name
        if not user_uuid:
            if user_name in self.users:
                user_uuid = user_name
            else:
                result = backend.search(object_type="user",
                                        attribute="name",
                                        value=user_name,
                                        realm=self.realm,
                                        return_type="uuid")
                if result:
                    user_uuid = result[0]
        if not user_uuid or user_uuid not in self.users:
            msg = _("User not in {object_type}.")
            msg = msg.format(object_type=self.type)
            return callback.error(msg)
        if not user_label:
            user_label = user_uuid

        msg = _("Remove user '{user_name}' from software bundle '{bundle}'?: ")
        msg = msg.format(user_name=user_label, bundle=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_user",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        self.users.remove(user_uuid)
        self.del_index("user", user_uuid)
        return self._cache(callback=callback)

    @check_acls(['add:host'])
    def add_host(self, host_name: Union[str,None]=None,
        host_uuid: Union[str,None]=None,
        callback: JobCallback=default_callback, **kwargs):
        """ Add a host of our site to the bundle. """
        if not host_uuid:
            host = self.get_member("host", host_name, callback=callback)
            if not host:
                return host
            host_uuid = host.uuid
        # Asked here, in the words of the other members: the question of
        # the base class names the type, "swbundle". A host that is in
        # already, or a new auto_remove, is left to it.
        force = kwargs.pop('force', False)
        if host_uuid not in self.hosts and not kwargs.get('auto_remove'):
            msg = _("Add host '{host_name}' to software bundle '{bundle}'?: ")
            msg = msg.format(host_name=host_name or host_uuid, bundle=self.name)
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()
            force = True
        return super().add_host(host_name=host_name,
                                host_uuid=host_uuid,
                                force=force,
                                callback=callback, **kwargs)

    @check_acls(['remove:host'])
    def remove_host(self, host_name: Union[str,None]=None,
        host_uuid: Union[str,None]=None,
        callback: JobCallback=default_callback, **kwargs):
        """ Remove a host from the bundle, asked as add_host() asks. """
        force = kwargs.pop('force', False)
        x_uuid = host_uuid
        if not x_uuid:
            x_uuid = self.get_host_uuid(host_name)
        if not x_uuid and host_name and stuff.is_uuid(host_name):
            x_uuid = host_name
        if x_uuid in self.hosts:
            msg = _("Remove host '{host_name}' from software bundle '{bundle}'?: ")
            msg = msg.format(host_name=host_name or x_uuid, bundle=self.name)
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()
            force = True
        # What is not in the bundle, the base class says so.
        return super().remove_host(host_name=host_name,
                                host_uuid=host_uuid,
                                force=force,
                                callback=callback, **kwargs)

    def _list_members(self, member_type: str, _caller: str="API",
        callback: JobCallback=default_callback):
        """ The names of the users or hosts of the bundle. """
        # Written out, so a grep for the ACL finds where it is asked.
        if member_type == "user":
            view_acl = "view:users"
        else:
            view_acl = "view:hosts"
        if not self.verify_acl(view_acl):
            msg = denied_msg(self, view_acl)
            return callback.error(msg, exception=PermissionDenied)
        result = []
        for x_uuid in getattr(self, f"{member_type}s"):
            x_oid = backend.get_oid(uuid=x_uuid,
                                    object_type=member_type,
                                    instance=True)
            # Show the UUID of a member that is gone instead of hiding it.
            if not x_oid:
                result.append(x_uuid)
                continue
            result.append(x_oid.name)
        result.sort()
        if _caller == "CLIENT":
            result = "\n".join(result)
        return callback.ok(result)

    def list_users(self, _caller: str="API",
        callback: JobCallback=default_callback, **kwargs):
        """ The users of the bundle. """
        return self._list_members("user", _caller=_caller, callback=callback)

    def list_hosts(self, _caller: str="API",
        callback: JobCallback=default_callback, **kwargs):
        """ The hosts of the bundle. """
        return self._list_members("host", _caller=_caller, callback=callback)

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
                ('users', 'user', None),
                ('hosts', 'host', None),
                ('inherits', 'swbundle', None),
                ]
        return super().remove_orphans(force=force,
                                    run_policies=run_policies,
                                    verbose_level=verbose_level,
                                    recursive=recursive,
                                    extra_ref_lists=extra_ref_lists,
                                    callback=callback,
                                    _caller=_caller,
                                    **kwargs)

    @object_lock(full_lock=True)
    @backend.transaction
    @run_pre_post_add_policies()
    @audit_log()
    @object_changelog("add")
    def add(
        self,
        verify_acls: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add a software bundle. """
        # Run parent class stuff e.g. verify ACLs.
        result = self._prepare_add(verify_acls=verify_acls,
                                    callback=callback, **kwargs)
        if result is False:
            return callback.error()
        # Add object using parent class.
        return super().add(verify_acls=verify_acls,
                            verbose_level=verbose_level,
                            callback=callback, **kwargs)

    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("delete")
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
        """ Delete software bundle. """
        if not self.exists():
            msg = _("Software bundle does not exist.")
            return callback.error(msg)

        # Get parent object to check ACLs.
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
            except Exception:
                return callback.error()

        # The bundles that take us in lose our packages, which is worth
        # saying.
        msg = None
        taken_in_by = get_parent_bundles(self.uuid)
        if taken_in_by:
            msg = _("{bundle_count} software bundle(s) take in this bundle and will lose its packages.")
            msg = msg.format(bundle_count=len(taken_in_by))
        if not self.ask_delete_confirmation(force=force,
                                            exception=msg,
                                            callback=callback):
            return callback.abort()

        # Take us out of them, so they hold no UUID of a bundle that is
        # gone.
        for x_uuid in taken_in_by:
            x_bundle = backend.get_object(object_type="swbundle",
                                        uuid=x_uuid)
            if not x_bundle:
                continue
            x_bundle.remove_bundle(self.uuid,
                                force=True,
                                verify_acls=False,
                                callback=callback)

        # Delete object using parent class.
        return super().delete(verbose_level=verbose_level,
                            force=force,
                            callback=callback,
                            **kwargs)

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
        """ Rename software bundle. """
        msg = _("Rename software bundle '{bundle}' to '{new_name}'?: ")
        msg = msg.format(bundle=self.name, new_name=new_name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        # Build new OID.
        new_oid = oid.get(object_type="swbundle",
                        realm=self.realm,
                        site=self.site,
                        unit=self.unit,
                        name=new_name)
        return self._rename(new_oid, callback=callback, _caller=_caller, **kwargs)

    def show_config(self, callback: JobCallback=default_callback, **kwargs):
        """ Show software bundle config. """
        if not self.verify_acl("view_public:object"):
            msg = denied_msg(self, "view_public:object")
            return callback.error(msg, exception=PermissionDenied)

        lines = []

        if self.verify_acl("view:packages") \
        or self.verify_acl("add:package") \
        or self.verify_acl("remove:package"):
            packages = ",".join(sorted(self.packages))
            lines.append(f'PACKAGES="{packages}"')
        else:
            lines.append('PACKAGES=""')

        # The ACLs written out, so a grep for one finds where it is asked.
        may_see = {
            'BUNDLES'   : self.verify_acl("view:bundles")
                        or self.verify_acl("add:bundle")
                        or self.verify_acl("remove:bundle"),
            'USERS'     : self.verify_acl("view:users")
                        or self.verify_acl("add:user")
                        or self.verify_acl("remove:user"),
            'HOSTS'     : self.verify_acl("view:hosts")
                        or self.verify_acl("add:host")
                        or self.verify_acl("remove:host"),
            }
        for x_type, x_field, x_list in (('swbundle', 'BUNDLES', self.inherits),
                                        ('user', 'USERS', self.users),
                                        ('host', 'HOSTS', self.hosts)):
            if not may_see[x_field]:
                lines.append(f'{x_field}=""')
                continue
            x_members = []
            for x_uuid in x_list:
                x_oid = backend.get_oid(uuid=x_uuid,
                                        object_type=x_type,
                                        instance=True)
                # Show the UUID of an orphan member instead of hiding it.
                if not x_oid:
                    x_members.append(x_uuid)
                    continue
                x_members.append(x_oid.name)
            x_members.sort()
            x_members = ",".join(x_members)
            lines.append(f'{x_field}="{x_members}"')

        return OTPmeObject.show_config(self,
                                    config_lines=lines,
                                    callback=callback,
                                    **kwargs)

    def show(self, **kwargs):
        """ Show software bundle details. """
        return self.show_config(**kwargs)

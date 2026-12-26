# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import sys
import copy
import time
import ujson
import types
import pprint
import datetime
import importlib
from typing import List
from typing import Union
from functools import wraps

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import re
from otpme.lib import oid
from otpme.lib import cli
from otpme.lib import jwt
from otpme.lib import json
from otpme.lib import stuff
from otpme.lib import trash
from otpme.lib import cache
from otpme.lib import config
from otpme.lib import locking
from otpme.lib import info_purposes
from otpme.lib import backend
from otpme.lib import otpme_acl
from otpme.lib import maintenance
from otpme.lib.humanize import units
from otpme.lib.audit import audit_log
from otpme.lib import multiprocessing
from otpme.lib.pki.cert import SSLCert
from otpme.lib.extensions import utils
from otpme.lib.cache import ldif_cache
from otpme.lib.otpme_acl import OTPmeACL
from otpme.lib.locking import object_lock
from otpme.lib.otpme_acl import check_acls
from otpme.lib.otpme_acl import denied_msg
from otpme.lib.otpme_acl import require_admin
from otpme.lib.encoding.base import encode
from otpme.lib.cache import ldap_search_cache
from otpme.lib.job.callback import JobCallback
from otpme.lib.typing import match_class_typing
from otpme.lib.policy import one_time_policy_run
from otpme.lib.changelog import object_changelog
from otpme.lib.cache import supported_acls_cache
from otpme.lib.otpme_acl import check_special_user
from otpme.lib.classes.object_config import ObjectConfig
from otpme.lib.classes import get_object_module_path
from otpme.lib.incremental_objects import IncrementalDict
from otpme.lib.incremental_objects import IncrementalList

from otpme.lib.exceptions import *

OBJECT_LOCK_TYPE = "object"

# Token types a user manages on an SSO portal's settings page next to
# the portal's SSO token (see OTPmeObject._get_portal_tokens()).
PORTAL_TOKEN_TYPES = ("fido2", "passkey", "tiqr", "totp", "otp_push")

# An info is one text per purpose and language, see info_purposes.py.
# DEFAULT_INFO_LANGUAGE is the one written without naming a language:
# the administrator's own note about the object. Imported above and
# named here, for the modules that take it from this one.
DEFAULT_INFO_LANGUAGE = info_purposes.DEFAULT_INFO_LANGUAGE
DEFAULT_PURPOSE = info_purposes.DEFAULT_PURPOSE

logger = config.logger
default_callback = config.get_callback()

# How many lines of a listing go over the connection in one message.
# One send() per line is one message per line, and a listing of some
# thousand of them pays that for each.
ACL_SEND_BLOCK = 100

# What a user shows to all others: their name, how to reach them at work,
# and what a service that binds as a normal user reads (mail server, unix
# account, a client that syncs by timestamp). No photo, that is private.
# REALM_USERS grants them (BASE_ACLGROUPS).
LDIF_PUBLIC_ATTRIBUTES = [
                    'givenName',
                    'sn',
                    'initials',
                    'title',
                    'preferredLanguage',
                    'telephoneNumber',
                    'facsimileTelephoneNumber',
                    'o',
                    'ou',
                    'departmentNumber',
                    'employeeType',
                    'manager',
                    'secretary',
                    'roomNumber',
                    'physicalDeliveryOfficeName',
                    'businessCategory',
                    'labeledURI',
                    'otpmeMailAlias',
                    'otpmeMailQuota',
                    'mailHost',
                    'mailRoutingAddress',
                    'userCertificate',
                    'userSMIMECertificate',
                    'uidNumber',
                    'gidNumber',
                    'homeDirectory',
                    'loginShell',
                    'gecos',
                    'createTimestamp',
                    'modifyTimestamp',
                    ]
# Default value of the "ldif_whitelist_attributes" site config parameter:
# LDIF attributes every authenticated user may read, without needing a
# "view:attribute:<attr>" ACL. These are the ones an LDAP client needs to
# find and identify an object at all. A token with ldap_verify_acls
# switched off gets nothing but them, so its own list names all it needs.
LDIF_WHITELIST_ATTRIBUTES = [
                    'dn',
                    'objectClass',
                    'uid',
                    'cn',
                    'displayName',
                    'entryUUID',
                    'l',
                    'mail',
                    'mailLocalAddress',
                    ]

# LDIF attributes that hold a secret. LDAP and show_ldif hand them out to
# nobody, admins included. In lower case: LDAP attribute names are case
# insensitive.
LDIF_SECRET_ATTRIBUTES = ('userpassword', 'userpkcs12')
# An LDAP entry has no DN without them, see get_ldif(). Also if they are
# not in the whitelist.
LDIF_NEEDED_ATTRIBUTES = ('dn', 'objectclass')

# Global ACLs that are valid for every OTPme object.
global_read_acls = [
                    "view_public",
                    "view_all",
                    "view",
                    "export",
                    # verify_signature() asks for it and it was in no
                    # list, so nobody but an admin could verify the
                    # signatures of an object. Its own ACL on purpose:
                    # the method says one may want to let somebody
                    # check a signature without letting them see the
                    # object.
                    "verify_signature",
                ]
global_write_acls = [
                    "all",
                    "rename",
                    "edit",
                    "set",
                    "add",
                    "remove",
                    "delete",
                    "enable",
                    "disable",
                    # No "import": nothing asks for it, reading an
                    # object in needs admin rights.
                    "touch",
                    # move() asks for it, here and in Unit.move(), and
                    # it was in no list: moving an object to another
                    # unit could be done by an admin only. Global,
                    # because the method is, and a write ACL, so a site
                    # we only have a copy of refuses it like the others
                    # (see write_acl_types below).
                    "move",
                ]
# ACL types that change the object (e.g. the "edit" of
# "edit:description"). The ones missing in global_write_acls are only
# used as value ACLs (e.g. "renew:cert").
write_acl_types = global_write_acls + [
                    "assign",
                    "clear",
                    "renew",
                    "revoke",
                ]
# What may still be changed on a realm/site that is managed somewhere
# else. The realms/sites sync keeps the first three when it updates our
# copy with the data of the site itself (see otpme/lib/daemon/hostd.py),
# everything else is overwritten. The status is not kept, but disabling
# a site is how one stops using it: a site we disabled is not contacted
# (hostd) and the realm master does not offer a disabled site to anyone
# (sync1.get_sites_command()).
# A touch changes nothing: it writes our copy again and builds its
# index, ACLs and LDIF anew, which is what a copy needs as much as the
# original does.
sync_safe_acls = [
                    "edit:description",
                    "enable:auth",
                    "disable:auth",
                    "enable:sync",
                    "disable:sync",
                    "enable:object",
                    "disable:object",
                    "touch",
                ]

global_read_value_acls = {
                    # show_oid(), show_uuid() and the first check of
                    # every show_config() ask for it.
                    "view_public" : [
                                "object",
                                ],
                    # No uuid, path, rel_path, read_oid, full_oid,
                    # checksum or sync_checksum: nothing asked for them,
                    # show prints the OID and the UUID with view:object.
                    "view"      : [
                                "object",
                                # list_acls() asks for it.
                                "acl",
                                "last_modified_by",
                                "policies",
                                "extension",
                                "attribute",
                                "acl_inheritance",
                                "status",
                                "config",
                                "description",
                                "info",
                                "last_modified",
                                "last_used",
                                "create_time",
                                "creator",
                                "resolver",
                                "resolver_key",
                                "resolver_checksum",
                                "changelog",
                                "auto_disable",
                                "auto_delete",
                                ],
            }

global_write_value_acls = {
                    "enable"    : [
                                "object",
                                "acl_inheritance",
                                ],
                    "disable"   : [
                                "object",
                                "acl_inheritance",
                                ],
                    "rename"    : [
                                "object",
                                ],
                    "delete"    : [
                                "object",
                                "attribute",
                                "acl",
                                # del_object_class() asks for it, and it
                                # was in no list: nobody but an admin
                                # could ever hold it.
                                "object_class",
                                ],
                    "add"       : [
                                "extension",
                                "attribute",
                                "acl",
                                # add_object_class(), see above.
                                "object_class",
                                ],
                    "assign"    : [
                                "policy",
                                ],
                    "remove"    : [
                                "extension",
                                "orphans",
                                "policy",
                                ],
                    "edit"      : [
                                "attribute",
                                "info",
                                "changelog",
                                # change_description() asks for
                                # "edit:description" and every object
                                # has one, but it was in no list, so
                                # nobody but an admin could ever hold
                                # it.
                                "description",
                                "auto_disable",
                                "auto_delete",
                                ],
                    "set"      : [
                                "config",
                                ],
                    "clear"     : [
                                "changelog",
                                ],
}

global_default_acls = []

# The member lists --auto-remove works for, and how a member leaves
# them: method and the name of its argument (see process_auto_remove()).
AUTO_REMOVE_METHODS = {
                    'tokens'                    : ('remove_token', 'token_path'),
                    'roles'                     : ('remove_role', 'role_name'),
                    'hosts'                     : ('remove_host', 'host_uuid'),
                    'devices'                   : ('remove_device', 'device_uuid'),
                    'master_password_tokens'    : ('remove_master_password_token', 'token_path'),
                    'root_mount_tokens'         : ('remove_root_mount_token', 'token_path'),
                    'no_mount_tokens'           : ('remove_no_mount_token', 'token_path'),
                    }

global_recursive_default_acls = []

def format_acl(raw_acl):
    """ An ACL as it is shown: the owner by its name and the ACL group by
    its name, e.g. "role:berlin/helpdesk:++@USERMANAGER". A role of our
    realm with its site, one of another realm with the realm in front, a
    token by its path. An owner that is gone keeps its UUID. """
    o_type = raw_acl.split(":")[0]
    o_uuid = raw_acl.split(":")[1]
    acl = ":".join(raw_acl.split(":")[2:])
    acl = otpme_acl.resolve_aclgroup_acl(acl)
    result = backend.search(attribute="uuid",
                            value=o_uuid,
                            return_type="path")
    if not result:
        return f"{o_type}:{o_uuid}:{acl}"
    x = oid.resolve_path(result[0], object_type=o_type)
    if o_type == "role":
        if x['realm'] == config.realm:
            return f"{o_type}:{x['site']}/{x['name']}:{acl}"
        return f"{o_type}:/{x['realm']}/{x['site']}/{x['name']}:{acl}"
    return f"{o_type}:{x['rel_path']}:{acl}"

def get_acls(read_acls, write_acls, split=False):
    """ Get all supported object ACLs """
    if split:
        otpme_object_read_acls, \
        otpme_object_write_acls = get_global_acls(split=True)
        _read_acls = otpme_acl.merge_acls(read_acls, otpme_object_read_acls)
        _write_acls = otpme_acl.merge_acls(write_acls, otpme_object_write_acls)
        return _read_acls, _write_acls
    global_acls = get_global_acls()
    _acls = otpme_acl.merge_acls(read_acls, write_acls)
    _acls = otpme_acl.merge_acls(_acls, global_acls)
    return _acls

def get_value_acls(read_value_acls, write_value_acls, split=False):
    """ Get all supported object value ACLs """
    if split:
        otpme_object_read_value_acls, \
        otpme_object_write_value_acls = get_global_value_acls(split=True)
        _read_value_acls = otpme_acl.merge_value_acls(read_value_acls,
                                    otpme_object_read_value_acls)
        _write_value_acls = otpme_acl.merge_value_acls(write_value_acls,
                                    otpme_object_write_value_acls)
        return _read_value_acls, _write_value_acls
    global_value_acls = get_global_value_acls()
    global_value_acls = stuff.copy_object(global_value_acls)
    _acls = otpme_acl.merge_value_acls(read_value_acls, write_value_acls)
    _acls = otpme_acl.merge_value_acls(_acls, global_value_acls)
    return _acls

def get_default_acls(default_acls):
    """ Get all supported object default ACLs """
    global_default_acls = get_global_default_acls()
    _acls = otpme_acl.merge_acls(default_acls, global_default_acls)
    return _acls

def get_recursive_default_acls(recursive_default_acls):
    """ Get all supported object recursive default ACLs """
    global_recursive_default_acls = get_global_recursive_default_acls()
    _acls = otpme_acl.merge_acls(recursive_default_acls,
                                global_recursive_default_acls)
    return _acls

def get_acls_string(acls):
    """ One ACL or a list of them, for a message to read. """
    if not acls:
        return ""
    if isinstance(acls, str):
        return acls
    return ", ".join([str(x) for x in acls])

def lookup_acl_owner(uuid, acl_owners, object_type=None):
    """ The type and the name of an ACL owner.

    handle_one_acl() wants it three times: whether it exists at all,
    which type it is where the ACL carries only the UUID, and its name
    for the message. Each of them asked the index again, for every ACL
    and every object of a walk, although the owner of an ACL does not
    change while the walk runs. And the lookup is cached, but writing
    an object throws that cache away (cache.add_instance()), so a walk
    that writes all the time never hits it.

    So it is asked once and remembered in <acl_owners>, a dict that
    travels with the walk. Returns (type, name), both None where there
    is no such object.
    """
    try:
        return acl_owners[uuid]
    except KeyError:
        pass
    owner = (None, None)
    if object_type:
        object_id = backend.get_oid(uuid=uuid,
                                    object_type=object_type,
                                    instance=True)
    else:
        # Only these two can own an ACL, see otpme_acl.decode().
        object_id = backend.get_oid(uuid=uuid,
                                    object_types=['role', 'token'],
                                    instance=True)
    if object_id:
        owner = (object_id.object_type, object_id.rel_path)
    acl_owners[uuid] = owner
    return owner

def get_global_acls(split=False):
    """ Get all supported object ACLs """
    if split:
        return list(global_read_acls), list(global_write_acls)
    _acls = otpme_acl.merge_acls(list(global_read_acls), list(global_write_acls))
    return _acls

def get_global_value_acls(split=False):
    """ Get all supported object value ACLs """
    if split:
        return global_read_value_acls, global_write_value_acls
    _acls = otpme_acl.merge_value_acls(global_read_value_acls, global_write_value_acls)
    return _acls

def get_global_default_acls():
    """ Get all supported object default ACLs """
    return global_default_acls

def get_global_recursive_default_acls():
    """ Get all supported object recursive default ACLs """
    return global_recursive_default_acls

def get_auth_roles(object_roles, token_uuid, nested_roles):
    """ The roles a token authenticates to an object through.

    A policy on a role has to apply to the logins that role lets
    through, and to no others: login times on a role the token does not
    reach this host by would refuse a login the role has nothing to do
    with. So a role counts here when both halves hold -- it is assigned
    to the object, and it holds the token.

    Both halves can run through nesting, and both ends of a chain are
    not enough to find the roles in the middle of it. A token in role C,
    C in B, B in A, A assigned to the host: the roles of the token are
    [C], the roles of the host are [A], and B is in neither list while
    being just as much a part of how the token gets in. So this walks
    down from the roles of the object -- which is where every role
    assigned to it is reachable from -- and keeps those that hold the
    token.

    This used to take the roles of the token and the roles of the
    object, each filtered by both halves, and intersect them. Each list
    says the whole thing by itself, so the intersection added nothing
    and dropped every chain longer than one role: a login times policy
    was silently skipped as soon as the token sat in a nested role.

    <object_roles> are the roles of the object, <nested_roles> hands
    over the roles nested inside one of them, all the way down.
    """
    auth_roles = []
    for role in object_roles:
        for x_role in [role] + list(nested_roles(role)):
            if not x_role.enabled:
                continue
            if x_role in auth_roles:
                continue
            # Nested as well: a role holds the token when any role
            # inside it does.
            if not x_role.is_assigned_token(token_uuid):
                continue
            auth_roles.append(x_role)
    return auth_roles

def run_pre_post_add_policies():
    """ Decorator to run pre/post-add policies. """
    def wrapper(f):
        @wraps(f)
        def wrapped(self, *f_args, **f_kwargs):
            # Call given class method.
            try:
                callback = f_kwargs['callback']
            except Exception:
                callback = default_callback
            try:
                run_policies = f_kwargs['run_policies']
            except Exception:
                run_policies = True
            try:
                verify_acls = f_kwargs['verify_acls']
            except Exception:
                verify_acls = True
            # The objecttemplates policy sets the template in a pre-add
            # hook, which runs before the method. So --no-template has
            # to be told to it here, not in add() itself.
            if f_kwargs.get('no_template'):
                self.ignore_policy_types.append("objecttemplates")
            if run_policies:
                try:
                    self._run_pre_add_policies(callback=callback)
                except PolicyException as e:
                    msg = str(e)
                    return callback.error(msg)
            result = f(self, *f_args, **f_kwargs)
            if result is not False:
                if run_policies:
                    try:
                        self._run_post_add_policies(verify_acls=verify_acls,
                                                    callback=callback)
                    except PolicyException as e:
                        msg = str(e)
                        return callback.error(msg)
            # Disable temporary policy ignorance.
            self.ignore_policy_types = []
            return result
        return wrapped
    return wrapper

# What a host gets about itself on top of what it gets about any other
# host. Host.get_sync_parameters() reads them (see daemon/hostd.py, which
# calls it on the host itself) to work out which users and tokens this
# host has to ask for at all. Without them a host that syncs by login
# token would quietly go back to syncing every user there is.
HOST_SELF_SYNC_FIELDS = [
                    "SYNC_BY_LOGIN_TOKEN",
                    "LOGINS_LIMITED",
                    "TOKENS",
                    "ROLES",
                    "SYNC_USERS_ENABLED",
                    "SYNC_GROUPS",
                    "SYNC_ROLES",
                    # Read by authorize_token(), which on a host asks the
                    # host object itself. Only its own are of use to it.
                    "TOKEN_LOGIN_INTERFACES",
                    ]

# Every view that needs a checksum of its own. Not every object has all
# of them -- a host has no node view of itself and only a host has a
# view of itself -- but the index attribute of each has to be registered
# once, here.
#
# The full view is not among them. It is the whole object, so its
# checksum is the checksum of the whole object, which the index already
# keeps as sync_checksum. Giving it a second name would mean writing
# every object's checksum twice and keeping the two in step.
#
# An untrusted host is not among them either. A host syncs with a node
# of its own site and with no other (HostDaemon.get_sync_connection()
# keeps the connection there, OTPmeHost.get_sync_parameters() refuses
# anything else), so on the serving side it is always of our site and
# always trusted -- see get_sync_audience(), which says so out loud.
SYNC_AUDIENCES = [
                "node:untrusted",
                "host:trusted",
                "host:trusted:sso",
                "host:self",
                "host:self:sso",
                ]

# What a write touches even when nothing about the object changed: the
# moment it was written, who wrote it, and the line that went into the
# changelog. A view checksum taken over those moves on every write, and
# every peer holding that view fetches an object that, by what it is
# given, has not changed -- which is what the views were meant to stop.
#
# They still travel: an object arrives with its timestamps, and the
# receiving side needs them (see OTPmeConfig.get_auth_user(), which asks
# the index whether the object it holds is still current). They are only
# left out of the hash.
#
# Not for the full view, which is the whole object and keeps the
# checksum of the whole object.
#
# The versions of the config are left out for the same reason. An
# upgrade writes a new version into every object it looks at, and most
# of the time it changes nothing a given view carries. A peer is to
# fetch an object when a field of its view changed, not because the
# number did.
VOLATILE_SYNC_FIELDS = [
                "CHANGELOG",
                "LAST_MODIFIED",
                "LAST_MODIFIED_BY",
                "LAST_MODIFIED_BY_CACHE",
                "VERSION",
                "SUB_VERSION",
                ]

# Where a field is written a second time. Taking the field out of a view
# is not enough while a copy of it rides along inside another field: the
# copy puts it back, and a change to it moves the view's checksum after
# all. So whenever a field goes, its copies go with it -- out of the
# view for a field the view does not carry (reduce_sync_config()), and
# out of the hash for a field that travels but must not be hashed
# (drop_volatile_fields()).
MIRRORED_FIELDS = {
            "DESCRIPTION"       : {
                        'INDEX'                 : ["description",
                                                "ldif:description"],
                        'LDIF'                  : ["description"],
                        'EXTENSION_ATTRIBUTES'  : ["description"],
                        },
            "LAST_MODIFIED"     : {
                        'INDEX'                 : ["last_modified",
                                                "ldif:modifyTimestamp"],
                        'LDIF'                  : ["modifyTimestamp"],
                        'EXTENSION_ATTRIBUTES'  : ["modifyTimestamp"],
                        },
            "LAST_MODIFIED_BY"  : {
                        'INDEX'                 : ["last_modified_by"],
                        },
            }

# The LDIF attributes a host searches by: the five nsscache builds a
# passwd entry from and the one it builds a group from (nsscache.py),
# plus the two the duplicate check looks at when a user or a group
# arrives (sync1.py). Every other ldif: attribute is indexed to be
# filtered on over LDAP, and a host serves no LDAP -- ldapd is started
# by clusterd, which a host does not run.
#
# Named here rather than taken from the registration, because the
# registration of an ldif: attribute happens when the extension that
# defines it is loaded (LDIFHandler.register_schema_attributes()). What
# is registered would then depend on what a process happened to load,
# and two nodes would hand out two different views of the same object.
HOST_LDIF_INDEX_ATTRIBUTES = [
                "ldif:cn",
                "ldif:uidNumber",
                "ldif:gidNumber",
                "ldif:loginShell",
                "ldif:homeDirectory",
                "ldif:memberUid",
                ]

def reduce_sync_index(sync_config, audience, object_type=None):
    """ Take out of the index what this view does not carry.

    The index travels whole otherwise, and then a peer fetches an object
    because something changed that it never reads -- admin_access_enabled
    on a user, last_backup on a node. Which view an attribute belongs to
    is said where the attribute is registered, so the answer sits next
    to the thing it is about, and adding an index attribute is a
    decision about where it goes (see
    OTPmeConfig.register_index_attribute()).

    What this object type says about an attribute wins over what the
    attribute says in general, because several object types set the
    same one and they do not have to agree.

    An attribute nobody registered stays. That is the base attributes of
    the index, and anything else that has not been looked at: a view
    that carries too much costs a sync that need not happen, one that
    carries too little loses a peer its object with nothing saying why.

    An ldif: attribute is the other way round, see
    HOST_LDIF_INDEX_ATTRIBUTES: it goes to a node, which answers LDAP
    about the object, and to a host only if a host looks it up.
    """
    try:
        object_index = dict(sync_config['INDEX'])
    except KeyError:
        return sync_config
    try:
        type_sync = config.index_attribute_sync_by_type[object_type]
    except KeyError:
        type_sync = {}
    peer_type = audience.split(":")[0]
    for attribute in list(object_index):
        if attribute.startswith("ldif:"):
            if peer_type == "node":
                continue
            if attribute in HOST_LDIF_INDEX_ATTRIBUTES:
                continue
            object_index.pop(attribute)
            continue
        try:
            attribute_sync = type_sync[attribute]
        except KeyError:
            try:
                attribute_sync = config.index_attribute_sync[attribute]
            except KeyError:
                continue
        if attribute_sync is True:
            continue
        if audience in attribute_sync:
            continue
        object_index.pop(attribute)
    sync_config['INDEX'] = object_index
    return sync_config

def check_index_attribute(key, object_type):
    """ Whether this object type may write this index attribute.

    A function rather than a method because a session is not an
    OTPmeObject and keeps an index of its own (see Session.add_index()),
    and a check only half the writers run is a check that says nothing.
    """
    if str(key).startswith("ldif:"):
        return
    if key not in config.index_attributes:
        msg = _("Index attribute not registered: {key}")
        msg = msg.format(key=key)
        raise OTPmeException(msg)
    if key in config.otpme_base_attributes:
        return
    if key in config.index_attribute_all_types:
        return
    try:
        type_sync = config.index_attribute_sync_by_type[object_type]
    except KeyError:
        type_sync = {}
    if key in type_sync:
        return
    msg = _("Index attribute not registered for object type: {key}: {object_type}")
    msg = msg.format(key=key, object_type=object_type)
    raise OTPmeException(msg)

def drop_mirrored_field(sync_config, field):
    """ Take a field's copies out of the fields that keep them. """
    try:
        mirrors = MIRRORED_FIELDS[field]
    except KeyError:
        return sync_config
    for holder in mirrors:
        try:
            holder_data = dict(sync_config[holder])
        except KeyError:
            continue
        if holder == "EXTENSION_ATTRIBUTES":
            # An extension keeps its own copy of what it put in the LDIF.
            for extension in holder_data:
                x_attributes = dict(holder_data[extension])
                for attribute in mirrors[holder]:
                    x_attributes.pop(attribute, None)
                holder_data[extension] = x_attributes
        else:
            for attribute in mirrors[holder]:
                holder_data.pop(attribute, None)
        # Put back a copy, never the dict the caller handed us: what
        # goes out to a peer is a shallow copy of the object's own
        # config (see get_sync_config()).
        sync_config[holder] = holder_data
    return sync_config

def drop_volatile_fields(sync_config):
    """ Take out of a config what a write touches whatever it did. """
    for field in VOLATILE_SYNC_FIELDS:
        sync_config.pop(field, None)
        drop_mirrored_field(sync_config, field)
    return sync_config

# What a node of a site we trust is given whole. A user of ours logs in
# over there, and that login is answered on the spot, which needs the
# secrets -- see AuthHandler, which fails the login of a user whose site
# does not trust us with the words "If we do not have users
# secrets/tokens auth must fail". Nothing else about us has to go there
# in full.
TRUSTED_SITE_FULL_TYPES = ["user", "token"]

def get_sync_relationship(peer, object_site_uuid=None, object_uuid=None):
    """ How much of an object the given peer may see.

    A trusted node syncs the whole object, secrets included, so anything
    it could read that way is not worth withholding from it elsewhere.
    An untrusted one gets what <sync_fields> lists for it and nothing
    more. For a host "trusted" is not that at all -- it only picks which
    of two field lists applies, see get_sync_field_names().

    A site we trust is a third answer, "trusted_site". It is not the
    same as trusted: we hand it our users and their tokens so they can
    log in over there, and that is the whole of what the trust is for.
    What it makes of the answer is get_sync_audience()'s to decide.

    Takes the object apart instead of an instance, because a sync list
    is built from the index, where there are no instances. Asking the
    same question twice in two places is how a checksum and the thing it
    describes drift apart.
    """
    # Check if this object is from peers site.
    if peer.site_uuid == object_site_uuid:
        return "trusted"
    # Check if this object is peers site.
    if peer.site_uuid == object_uuid:
        return "trusted"
    # Check if peer is from our site.
    if peer.site_uuid == config.site_uuid:
        return "trusted"
    # Check if peer is from one of our trusted sites.
    our_site = backend.get_object(object_type="site",
                                uuid=config.site_uuid)
    if peer.site_uuid in our_site.trusted_sites:
        return "trusted_site"
    return "untrusted"

def get_sync_audience(peer, object_site_uuid=None, object_uuid=None,
    object_type=None):
    """ Which view of an object the given peer gets.

    Everything that decides how much of an object goes out, said in one
    word. The checksum of a view is stored under that word, so the
    marker a peer compares is built from the same decision that builds
    what the peer receives -- see OTPmeObject.get_sync_field_names().
    """
    # A host gets more about itself than about any other host, but not
    # everything: its join and leave OTPs are checked where they are
    # used, which is the other end.
    if object_type == "host" and peer.type == "host":
        if peer.uuid == object_uuid:
            audience = "host:self"
            if peer_is_sso_host(peer):
                audience = f"{audience}:sso"
            return audience

    relationship = get_sync_relationship(peer=peer,
                                        object_site_uuid=object_site_uuid,
                                        object_uuid=object_uuid)

    if relationship == "trusted_site":
        # A node of a site we trust gets our users and their tokens
        # whole, because it answers their logins itself, and the
        # reduced view of everything else.
        if peer.type == "node" and object_type in TRUSTED_SITE_FULL_TYPES:
            return "full"
        relationship = "untrusted"

    if peer.type == "host" and relationship != "trusted":
        # A host syncs with a node of its own site and with no other:
        # HostDaemon.get_sync_connection() keeps the connection there,
        # and OTPmeHost.get_sync_parameters() refuses a peer from
        # anywhere else. So on this side a host is of our site and
        # trusted, and there is no other host view -- none is listed in
        # SYNC_AUDIENCES and none is hashed, so answering with one would
        # send the host asking for a checksum nobody wrote, on every
        # run, for ever. Say so instead.
        msg = _("Host from another site: {peer}")
        msg = msg.format(peer=peer.oid)
        raise OTPmeException(msg)

    if peer.type == "node":
        # Trusted nodes are allowed to sync all fields.
        if relationship == "trusted":
            return "full"
        return f"node:{relationship}"

    audience = f"{peer.type}:{relationship}"
    if peer.type == "host":
        if peer_is_sso_host(peer):
            audience = f"{audience}:sso"
    return audience

def peer_is_sso_host(peer):
    """ Whether the given peer is one of the SSO hosts of our site. """
    own_site = backend.get_object(uuid=config.site_uuid)
    if not own_site:
        return False
    return peer.uuid in own_site.sso_hosts

def load_object(force=True):
    """ Decorator to make sure the object gets (re) loaded. """
    def wrapper(f):
        @wraps(f)
        def wrapped(self, *f_args, **f_kwargs):
            # Call given class method.
            result = f(self, *f_args, **f_kwargs)
            # Load object if method was succesful.
            if result is not False:
                if force or not self._modified:
                    self._load_object()
            return result
        return wrapped
    return wrapper

def oid_getter(path):
    """ Get OID from path. """
    objects_dir = backend.get_data_dir("objects")
    if not path.startswith(objects_dir):
        return
    object_part_regex = f'^{objects_dir}/'
    object_part = re.sub(object_part_regex, r'', path)
    object_type_regex = '.*[.]([^./]*)$'
    object_type = re.sub(object_type_regex, r'\1', object_part)

    oid_path = []
    for x in object_part.split("/"):
        o_type = re.sub(object_type_regex, r'\1', x)
        object_regex = f'[.]{o_type}$'
        o = re.sub(object_regex, r'', x)
        oid_path.append(o)
    oid_path = "/" + "/".join(oid_path)

    result = oid.resolve_path(oid_path, object_type=object_type)
    object_realm = result['realm']
    object_site = result['site']
    object_unit = result['unit']
    object_rel_path = result['rel_path']
    object_owner = result['owner']
    object_name = result['name']

    object_id = oid.OTPmeOid(object_type=object_type,
                            realm=object_realm,
                            site=object_site,
                            unit=object_unit,
                            rel_path=object_rel_path,
                            name=object_name,
                            user=object_owner)
    return object_id


REGISTER_BEFORE = []
REGISTER_AFTER = [
                #'otpme.lib.daemon.controld',
                'otpme.lib.extensions.ldif_handler',
                'otpme.lib.classes.data_objects.cert',
                'otpme.lib.classes.data_objects.rsa_key',
                'otpme.lib.compression',
                'otpme.lib.encryption',
                'otpme.lib.encoding',
                #'otpme.lib.extensions',
                #'otpme.lib.classes.policy',
                #'otpme.lib.classes.unit',
                ]

def register():
    """ Register object stuff. """
    register_backend()
    register_config_parameters()
    locking.register_lock_type(OBJECT_LOCK_TYPE, module=__file__)

def register_backend():
    # Register index attributes.
    # What every copy of an object needs whatever else it carries.
    # Written by OTPmeBaseObject.add() and OTPmeObject.add_extension(),
    # so every object type has them and says the same about them.
    config.register_index_attribute('realm_uuid', sync=True,
                                    object_types="all")
    config.register_index_attribute('site_uuid', sync=True,
                                    object_types="all")
    config.register_index_attribute('extension', sync=True,
                                    object_types="all")
    # The versions of the object config, so an upgrade can ask for the
    # objects it still has to do. Asked on the site that owns the
    # object only, and kept out of every view: a peer is not to fetch
    # an object because its version moved (see VOLATILE_SYNC_FIELDS).
    config.register_index_attribute('version', sync=False,
                                    object_types="all")
    config.register_index_attribute('sub_version', sync=False,
                                    object_types="all")
    # A node answers LDAP queries about these objects and needs the
    # description for that; a host serves no LDAP.
    config.register_index_attribute('description', sync=["node:untrusted"],
                                    object_types="all")
    # The purposes an object has an info text for (see info_purposes.py),
    # so the objects with one can be found. Next to the description.
    config.register_index_attribute(info_purposes.INDEX_ATTRIBUTE,
                                    sync=["node:untrusted"],
                                    object_types="all")
    # Asked for by the management interface only.
    config.register_index_attribute('acl_inheritance_enabled',
                                    sync=["node:untrusted"],
                                    object_types="all")
    # logins_limited is registered by the client, the host and the node,
    # which are what OTPmeClientObject stands behind; sync_user by the
    # role, the group and the host; last_backup by the node and the
    # share, which are the objects backupd runs for.
    # Never lands in an object's index: index_search() answers a search
    # for an ACL out of the ACL tables, so nothing ever adds one here
    # and what is said about its views has nothing to act on. Said all
    # the same, so the next reader does not take it for an oversight.
    config.register_index_attribute('acl', sync=["node:untrusted"],
                                    object_types="all")
    # What belongs to what. A host decides who may log in and builds
    # its nsscache out of these, and they move only when somebody
    # really is assigned or unassigned. The group is not among them:
    # the scope, the share and the user set that one, see there.
    config.register_index_attribute('unit', sync=True,
                                    object_types="all")
    config.register_index_attribute('role', sync=True,
                                    object_types="all")
    config.register_index_attribute('token', sync=True,
                                    object_types="all")
    config.register_index_attribute('policy', sync=True,
                                    object_types="all")
    config.register_index_attribute('enabled', sync=True,
                                    object_types="all")
    # Only ever searched: User.find_signatures() asks which objects a
    # user signed, which is a management command and runs on a node.
    config.register_index_attribute('signature', sync=["node:untrusted"],
                                    object_types="all")
    # What every copy of an object says about itself, whatever else it
    # carries. last_modified is what the receiving side compares to
    # know the object it holds is no longer current, see
    # OTPmeConfig.get_auth_user().
    config.register_index_attribute('object_uuid', sync=True,
                                    object_types="all")
    config.register_index_attribute('create_time', sync=True,
                                    object_types="all")
    config.register_index_attribute('last_modified', sync=True,
                                    object_types="all")
    config.register_index_attribute('last_modified_by', sync=True,
                                    object_types="all")
    # What a resolver of this site put here, and what it made it from.
    # A resolver runs on a node of the site it belongs to.
    config.register_index_attribute('resolver', sync=["node:untrusted"],
                                    object_types="all")
    config.register_index_attribute('resolver_key',
                                    sync=["node:untrusted"],
                                    object_types="all")
    config.register_index_attribute('resolver_checksum',
                                    sync=["node:untrusted"],
                                    object_types="all")
    # When an unused object disables itself, which the site that owns
    # it works out.
    config.register_index_attribute('auto_disable',
                                    sync=["node:untrusted"],
                                    object_types="all")
    # When the object deletes itself, which the site that owns it works
    # out (see process_auto_delete()).
    config.register_index_attribute('auto_delete',
                                    sync=["node:untrusted"],
                                    object_types="all")
    # Has members that leave on their own, which the site that owns it
    # works out (see process_auto_remove()).
    config.register_index_attribute('auto_remove',
                                    sync=["node:untrusted"],
                                    object_types="all")
    # Where the object came from. A session says it too, and says it
    # for itself, see session.py.
    config.register_index_attribute('origin', sync=True,
                                    object_types="all")
    # The checksum of one view of the object, one attribute per view.
    # A sync list asks for the one of the view its peer gets, so that a
    # change to a field that peer never receives does not send it
    # looking (see update_sync_checksums() and backend.get_sync_list()).
    for audience in SYNC_AUDIENCES:
        config.register_index_attribute(f"sync_checksum:{audience}",
                                        object_types="all")
    # Names of the config parameters set on the object (not their
    # values), to find the objects that have a parameter set. Asked for
    # through "otpme-tool search", which a node answers out of its own
    # site only (see the search branch of OTPmeMgmtP1), so a copy held
    # somewhere else is never the one that answers.
    config.register_index_attribute('config', sync=[],
                                    object_types="all")

def name_len_setter(value, **kwargs):
    """ Shared setter for the per-object-type max_<type>_name_len config
    parameters. Each object class passes this as setter= when it
    registers its own parameter; it coerces the CLI string to a
    positive int. """
    try:
        value = int(value)
    except (TypeError, ValueError):
        msg = _("max name length must be an integer")
        raise ValueError(msg) from None
    if value < 1:
        msg = _("max name length must be positive")
        raise ValueError(msg)
    return value

def uuid_exists(object_uuid):
    """ Whether an object with this UUID is there, of whatever type. """
    return bool(backend.get_oid(object_uuid))

def uuid_orphans(value):
    """ The orphans of a config parameter that keeps one UUID or a list
    of them (see register_config_parameter()): the UUIDs of objects that
    are gone. A renamed or moved object keeps its UUID and is no orphan.
    """
    if not value:
        return []
    if isinstance(value, str):
        value = value.split(",")
    return [x for x in value if not uuid_exists(x)]

def trust_orphans(value):
    """ The orphans of a trust parameter (vlan_trusts,
    device_token_roles_trusts): its entries are "<site>",
    "<site>:<site>", "<site>:<site>/<vlan>" or "<site>:<role>", all of
    them UUIDs. An entry is an orphan when one of them is gone. """
    if not value:
        return []
    if isinstance(value, str):
        value = value.split(",")
    orphans = []
    for entry in value:
        for x_uuid in entry.replace("/", ":").split(":"):
            if not uuid_exists(x_uuid):
                orphans.append(entry)
                break
    return orphans

def token_role_list_setter(object_ids, **kwargs):
    """ Shared setter for a config parameter naming tokens and roles.

    Resolves the given token and role OIDs to their UUIDs. Written as
    OIDs because that is what an administrator reads, and stored as
    UUIDs so a rename keeps the permission with the object it was given
    to, and a new object of the same name does not inherit it. Same
    reasoning as site_admin_blacklist.

    Used by allow_confd_jobs and allow_inventory, which ask the same
    question -- which tokens and roles -- about two different things.
    """
    if isinstance(object_ids, str):
        object_ids = object_ids.split(",")
    object_uuids = []
    for x_object_id in object_ids:
        x_object_id = x_object_id.strip()
        if not x_object_id:
            continue
        # Verifies the OID itself and raises on a malformed one.
        x_oid = oid.get(x_object_id)
        if x_oid.object_type not in ['token', 'role']:
            msg = _("Not a token or role: {object_id}")
            msg = msg.format(object_id=x_object_id)
            raise ValueError(msg)
        x_uuid = backend.get_uuid(x_oid)
        if not x_uuid:
            msg = _("Unknown object: {object_id}")
            msg = msg.format(object_id=x_object_id)
            raise ValueError(msg)
        if x_uuid in object_uuids:
            continue
        object_uuids.append(x_uuid)
    return object_uuids

def token_role_list_getter(object_uuids, **kwargs):
    """ The other way round, for showing it. """
    if isinstance(object_uuids, str):
        object_uuids = object_uuids.split(",")
    object_ids = []
    for x_uuid in object_uuids:
        x_object_id = backend.get_oid(uuid=x_uuid, full=False)
        if not x_object_id:
            # Show the unresolvable entry instead of hiding it.
            object_ids.append(x_uuid)
            continue
        object_ids.append(x_object_id)
    return object_ids

def token_role_list_allows(allowed, token):
    """ Whether <token> is named in such a list.

    A token counts as named when it is in a named role, however deep
    the role nesting goes.
    """
    if token is None:
        return False
    if not allowed:
        return False
    if token.uuid in allowed:
        return True
    try:
        token_roles = token.get_roles(return_type="uuid", recursive=True)
    except Exception as e:
        log_msg = _("Failed to get roles of token '{token}': {e}", log=True)[1]
        log_msg = log_msg.format(token=token.rel_path, e=e)
        logger.warning(log_msg)
        return False
    for role_uuid in token_roles:
        if role_uuid in allowed:
            return True
    return False

def is_empty_value(value):
    """ Whether a stored config parameter value is the empty one that
    allow_empty lets somebody set: [] or "". Not None, which is unset. """
    if isinstance(value, (list, str)):
        return len(value) == 0
    return False

def text_len_setter(value, **kwargs):
    """ Setter for max_description_len and max_info_len: a positive int. """
    try:
        value = int(value)
    except (TypeError, ValueError):
        msg = _("max length must be an integer")
        raise ValueError(msg) from None
    if value < 1:
        msg = _("max length must be positive")
        raise ValueError(msg)
    return value

def register_config_parameters():
    """ Register config parameters. """
    # How long an object's description and its info (per language) may
    # be. Checked when they are changed, never on load, so lowering a
    # limit does not break existing objects. The info is shown on the SSO
    # portal and may hold a few paragraphs, the description is one line.
    config.register_config_parameter(name="max_description_len",
                                    ctype=int,
                                    default_value=1024,
                                    setter=text_len_setter,
                                    object_types=['site', 'unit'])
    config.register_config_parameter(name="max_info_len",
                                    ctype=int,
                                    default_value=16384,
                                    setter=text_len_setter,
                                    object_types=['site', 'unit'])
    # Whether an object hostd deletes for its auto_delete time goes to
    # the trash, as one deleted by hand does by default. See
    # OTPmeObject.process_auto_delete().
    config.register_config_parameter(name="auto_delete_objects_to_trash",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=['site', 'unit'])
    # Object types our config parameters are valid for.
    object_types = [
                    'site',
                    'unit',
                    'token',
                    ]
    # With this setting you can configure when OTPme should ask user for confirmation
    # (e.g. when deleting a user)
    # Valid settings:
    #   - force (Never ask for confirmation)
    #   - normal (Ask user in important cases e.g. when deleting an object will also
    #     delete child objects)
    #   - paranoid (Ask user for almost anything)
    valid_confirmation_polies = ['paranoid', 'normal', 'force']
    def confirmation_policy_setter(confirmation_policy, **kwargs):
        if confirmation_policy not in valid_confirmation_polies:
            msg = "Invalid confirmation policy: {policy}"
            msg = msg.format(policy=confirmation_policy)
            raise ValueError(msg)
        return confirmation_policy
    config.register_config_parameter(name="confirmation_policy",
                                    ctype=str,
                                    default_value="paranoid",
                                    setter=confirmation_policy_setter,
                                    valid_values=valid_confirmation_polies,
                                    object_types=object_types)
    # Object types our config parameters are valid for. A script is one
    # of them because a script carries signatures of its own (see
    # classes/script.py), so it is an object these two say something
    # about.
    object_types = [
                    'site',
                    'unit',
                    'user',
                    'token',
                    'script',
                    ]
    # The objects that can have a token assigned to them and sign that
    # assignment: add_token() signs the token, with tags that say which
    # of them the token was put into (see add_token() further down), and
    # it asks auto_sign of the object the token goes into -- that object
    # owns the assignment, and otpme-role add_token --sign sits there
    # too. So each of them can say "sign what I take in", which it could
    # not while the parameter was not registered for it: the value was
    # then looked for on the unit above it and on the site, which was
    # nobody's decision.
    #
    # Not the client: a signature on an assignment of a client is read
    # by nothing (the only verification of a token signature is the
    # authorized_keys a host writes, and that asks whose token it is,
    # never which client it was assigned to), so Client.add_token()
    # signs nothing and there is nothing here to decide.
    assignment_types = [
                    'role',
                    'group',
                    'accessgroup',
                    'host',
                    'node',
                    ]
    # auto_sign is about the object that changes: it wants to be signed.
    # Who makes the change has sign_changes. On a user or a token the one
    # name would have meant both.
    auto_sign_types = [
                    'site',
                    'unit',
                    'script',
                    ]
    config.register_config_parameter(name="auto_sign",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=auto_sign_types + assignment_types)
    # What this user or token changes gets signed, see auto_sign below.
    config.register_config_parameter(name="sign_changes",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=['user', 'token'])
    # Auto-revoke object signatures.
    config.register_config_parameter(name="auto_revoke",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=object_types)
    # Whether commands on an object are recorded in its changelog. Valid for all
    # tree object types (incl. site/unit/token) and resolved with inheritance
    # (object -> unit -> site). A site that wants to enforce its setting for all
    # of its objects adds it to 'force_site_config_parameters' (below).
    # NOTE: we pass config.tree_object_types by reference. It is (possibly) still
    # empty here (this module registers before the classes register their types),
    # but register_object_type() appends to that same list in place, so it is
    # complete by the time object_types is read at runtime. Do NOT build a new
    # list (e.g. '+ [...]'), that would freeze an incomplete copy.
    config.register_config_parameter(name="changelog",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=config.tree_object_types)
    # Allow changelog clearing?
    config.register_config_parameter(name="allow_changelog_clearing",
                                    ctype=bool,
                                    default_value=True,
                                    object_types=config.tree_object_types)
    # Site only: config parameters the site enforces for all of its objects.
    # For each parameter listed here the site's own value overrides the value
    # set on the object (or inherited from its unit). See
    # OTPmeObject.get_config_parameter().
    def force_site_config_parameters_setter(parameters, **kwargs):
        if isinstance(parameters, str):
            parameters = parameters.split(",")
        _parameters = []
        for x in parameters:
            x = x.strip()
            if not x:
                continue
            if x == "force_site_config_parameters":
                msg = _("Parameter cannot force itself: {parameter}")
                msg = msg.format(parameter=x)
                raise ValueError(msg)
            # Make sure we only accept registered parameters.
            try:
                para_data = config.get_config_parameter(x)
            except NotRegistered:
                msg = _("Unknown config parameter: {parameter}")
                msg = msg.format(parameter=x)
                raise ValueError(msg)
            # A parameter the site itself cannot hold has no value to enforce.
            if "site" not in para_data['object_types']:
                msg = _("Config parameter not valid for sites: {parameter}")
                msg = msg.format(parameter=x)
                raise ValueError(msg)
            _parameters.append(x)
        return _parameters
    config.register_config_parameter(name="force_site_config_parameters",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=force_site_config_parameters_setter,
                                    object_types=['site'])
    # LDIF attributes that are readable without a "view:attribute:<attr>"
    # ACL. Set on the requesting token it wins over the site's value (see
    # get_ldif_whitelist_attributes()). admin_only because it hands out
    # attributes of objects other than the one it is set on, so an ACL on
    # that object says nothing about whether the value is acceptable.
    def ldif_whitelist_attributes_setter(attributes, **kwargs):
        if isinstance(attributes, str):
            attributes = attributes.split(",")
        _attributes = []
        for x in attributes:
            x = x.strip()
            if not x:
                continue
            if x in _attributes:
                continue
            if x.lower() in LDIF_SECRET_ATTRIBUTES:
                msg = _("Attribute cannot be whitelisted: {attribute}")
                msg = msg.format(attribute=x)
                raise ValueError(msg)
            _attributes.append(x)
        return _attributes
    config.register_config_parameter(name="ldif_whitelist_attributes",
                                    ctype=list,
                                    warn_if_exists=True,
                                    setter=ldif_whitelist_attributes_setter,
                                    default_value=LDIF_WHITELIST_ATTRIBUTES,
                                    admin_only=True,
                                    object_types=['site', 'token'])

def get_ldif_whitelist_attributes(auth_token=None):
    """ Get the LDIF attributes that are readable without an ACL.

    Comes from the "ldif_whitelist_attributes" config parameter. A value
    on the requesting token itself wins, so a token can be given a
    narrower (or wider) view than the rest of the site. Without one we
    fall back to our own site: the site answering the LDAP request
    decides which attributes of its objects it hands out without a
    "view:attribute" ACL.

    Callers that do not run with config.auth_token set (e.g. ldapd,
    which keeps the bound token per connection) pass it explicitly.
    The built-in list applies while neither is reachable.
    """
    if auth_token is None:
        auth_token = config.auth_token
    if auth_token:
        try:
            whitelist = auth_token.get_config_parameter("ldif_whitelist_attributes",
                                                        recursive=False)
        except Exception:
            whitelist = None
        if whitelist is not None:
            return whitelist
    if not config.site_uuid:
        return LDIF_WHITELIST_ATTRIBUTES
    my_site = backend.get_object(object_type="site", uuid=config.site_uuid)
    if not my_site:
        return LDIF_WHITELIST_ATTRIBUTES
    try:
        whitelist = my_site.get_config_parameter("ldif_whitelist_attributes")
    except Exception:
        return LDIF_WHITELIST_ATTRIBUTES
    if whitelist is None:
        return LDIF_WHITELIST_ATTRIBUTES
    return whitelist

def get_ldif_whitelist_id(auth_token=None, whitelist=None):
    """ Get a stable ID of the LDIF whitelist currently in effect.

    Belongs into the key of every cache that holds ACL filtered LDIF
    data. Without it a changed "ldif_whitelist_attributes" would keep
    handing out entries that were built with the old list.

    Callers that resolved the list already pass it in, so we do not look
    it up twice.
    """
    if whitelist is None:
        whitelist = get_ldif_whitelist_attributes(auth_token=auth_token)
    return ','.join(sorted(whitelist))

def get_on_request_attributes(auth_token=None):
    """ Get the attributes that are only handed out when asked for.

    Comes from the "ldap_on_request_attributes" config parameter of the
    requesting token (token -> user -> unit -> site), so a client that
    really wants the photos with every search can be exempted. Without a
    token we ask our own site, and where nothing is set nothing is held
    back. Returned lowercase: LDAP attribute names are case insensitive.
    """
    attributes = None
    if auth_token:
        try:
            attributes = auth_token.get_config_parameter("ldap_on_request_attributes")
        except Exception:
            attributes = None
    if attributes is None:
        my_site = None
        if config.site_uuid:
            my_site = backend.get_object(object_type="site",
                                        uuid=config.site_uuid)
        if my_site:
            try:
                attributes = my_site.get_config_parameter("ldap_on_request_attributes")
            except Exception:
                attributes = None
    return {x.lower() for x in attributes or []}

def get_ldap_verify_acls(auth_token):
    """ Whether the ACLs of an object decide what LDAP shows the token. """
    if not auth_token:
        return False
    if auth_token.get_config_parameter("ldap_verify_acls") is False:
        return False
    if auth_token.is_admin():
        return False
    return True

def is_ldif_whitelist_only(verify_acls, auth_token):
    """ Whether the token is shown the attributes of the whitelist and no
    others. Without ACLs they are what is left to decide, and only an
    admin gets all. A list of what must not go out would let through
    whatever was forgotten on it. """
    if verify_acls:
        return False
    if auth_token and auth_token.is_admin():
        return False
    return True

def is_hidden_ldif_attribute(attribute, whitelist, whitelist_only):
    """ Whether the attribute is shown on no object at all. The whitelist
    is in lower case. """
    attribute = attribute.lower()
    if attribute in LDIF_SECRET_ATTRIBUTES:
        return True
    return whitelist_only and attribute not in whitelist

def get_visible_ldif_attributes(attributes, object_type, acl_list, whitelist,
    whitelist_only, attribute_verifier=None):
    """ Those of the attributes the token is shown on the object.

    The one place that decides it, for ldapd, show_ldif and the ldif:
    fields of show. The whitelist is in lower case. Without
    <attribute_verifier> the ACLs do not count. """
    visible = []
    for x_attr in attributes:
        if is_hidden_ldif_attribute(x_attr, whitelist, whitelist_only):
            continue
        visible.append(x_attr)
    if attribute_verifier is None:
        return visible
    need_acl = [x for x in visible if x.lower() not in whitelist]
    if not need_acl:
        return visible
    granted = attribute_verifier.get_visible(need_acl, acl_list, object_type)
    return [x for x in visible if x not in need_acl or x in granted]

class LDIFViewer(object):
    """ What LDAP would show the token we run with, outside of ldapd.

    In API mode there may be no token. Then all but the secrets. """
    def __init__(self):
        auth_token = config.auth_token
        self.attribute_verifier = None
        whitelist = get_ldif_whitelist_attributes(auth_token=auth_token)
        self.whitelist = frozenset([x.lower() for x in whitelist])
        self.whitelist = self.whitelist.union(LDIF_NEEDED_ATTRIBUTES)
        if not auth_token and config.use_api:
            self.whitelist_only = False
            return
        verify_acls = get_ldap_verify_acls(auth_token)
        self.whitelist_only = is_ldif_whitelist_only(verify_acls, auth_token)
        if verify_acls:
            self.attribute_verifier = otpme_acl.AttributeVerifier(auth_token)

    def get_visible(self, attributes, object_type, acl_list):
        """ Those of the attributes that are shown. """
        return get_visible_ldif_attributes(attributes, object_type, acl_list,
                            self.whitelist, self.whitelist_only,
                            attribute_verifier=self.attribute_verifier)

def get_ldif(ldif, attributes=None, fake_dc=None, text=False,
    truncate_jpeg_photo=False):
    """ Return objects LDIF. """
    # Sort LDIF: dn -> sorted(objectClasses) -> sorted(attributes)
    _dn = None
    _ocs = []
    _ldif = []
    _attrs = []
    for x in sorted(ldif):
        if x == "dn":
            _dn = ldif[x][0]
        elif x == "objectClass":
            _ocs = ldif[x]
        else:
            for v in ldif[x]:
                _attrs.append((x, v))

    if attributes is None or "dn" in attributes:
        if _dn:
            # Add fake DC to LDIF. This is used to allow LDAP authentication
            # to different clients/accessgroups by specifying the client as DC.
            if fake_dc:
                realm_len = len(config.realm.split("."))
                dn_parts = _dn.split(",")
                dc = f"dc={fake_dc}"
                dn_parts.insert(-realm_len, dc)
                _dn = ",".join(dn_parts)

    for x in _attrs:
        a = x[0]
        v = x[1]
        if attributes is not None:
            if a not in attributes:
                continue
        attr = f"{a}: {v}"
        if isinstance(v, str):
            if stuff.contains_non_ascii(v):
                v = encode(v, "base64")
                attr = f"{a}:: {v}"
            if a == "jpegPhoto":
                if truncate_jpeg_photo:
                    attr = f"{a}:: {v[:8]}"
                else:
                    attr = f"{a}:: {v}"
        _ldif.append(attr)

    if attributes is None or "objectClass" in attributes:
        if _ocs:
            _ocs.sort(reverse=True)
        for x in _ocs:
            _ldif.insert(0, f'objectClass: {x}')
        _ldif.insert(0, f'dn: {_dn}')

    result = _ldif.copy()
    if text:
        result = "\n".join(result)

    return result

@match_class_typing
class OTPmeLockObject(object):
    """ OTPme lock object. """
    def __init__(self):
        self.full_write_lock = False

    @property
    def _object_lock(self):
        try:
            _lock = locking.get_lock(OBJECT_LOCK_TYPE, self.oid.read_oid)
        except Exception:
            return
        return _lock

    def acquire_lock(
        self,
        lock_caller: str,
        write: bool=False,
        recursive: bool=False,
        skip_same_caller: bool=False,
        timeout: Union[int,None]=None,
        reload_on_change: bool=True,
        full: bool=False,
        cluster: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        ):
        """ Acquire object lock. """
        if self.offline:
            return
        if full:
            self.full_write_lock = True
        # Acquire object lock. We use the object ID as lock ID to prevent
        # issues when adding a new object (e.g. new object has no UUID).
        if self._object_lock:
            self._object_lock.acquire_lock(lock_caller=lock_caller,
                                    skip_same_caller=skip_same_caller)
        else:
            old_uuid = backend.get_uuid(self.oid)
            old_checksum = backend.get_checksum(self.oid)
            object_existed = backend.object_exists(self.oid)
            try:
                locking.acquire_lock(lock_type=OBJECT_LOCK_TYPE,
                                    lock_id=self.oid.read_oid,
                                    lock_caller=lock_caller,
                                    write=write,
                                    timeout=timeout,
                                    cluster=cluster,
                                    callback=callback)
            except LockWaitTimeout:
                raise
            except Exception as e:
                config.raise_exception()
                msg = _("Failed to acquire lock: {error}")
                msg = msg.format(error=e)
                raise OTPmeException(msg) from e
            if object_existed:
                if not backend.object_exists(self.oid):
                    msg = _("Object deleted while waiting for lock: {obj}")
                    msg = msg.format(obj=self)
                    self._object_lock.release_lock(lock_caller=lock_caller)
                    raise LockWaitAbortObjectDeleted(msg)
                if self.uuid:
                    object_id = backend.get_oid(self.uuid,
                                                instance=True,
                                                object_type=self.type)
                    if object_id and object_id != self.oid:
                        msg = _("Object renamed while waiting for lock: {obj}")
                        msg = msg.format(obj=self)
                        self._object_lock.release_lock(lock_caller=lock_caller)
                        raise LockWaitAbort(msg)
                object_uuid = backend.get_uuid(self.oid)
                if object_uuid != old_uuid:
                    msg = _("Object re-created while waiting for lock: {obj}")
                    msg = msg.format(obj=self)
                    self._object_lock.release_lock(lock_caller=lock_caller)
                    raise LockWaitAbort(msg)
                new_checksum = backend.get_checksum(self.oid)
                if old_checksum != new_checksum:
                    if not reload_on_change:
                        msg = _("Object changed while waiting for lock: {obj}")
                        msg = msg.format(obj=self)
                        raise LockWaitAbort(msg)
                    #if self._modified:
                    #    msg = _("Will not auto-reload modified object: {self}")
                    #    msg = msg.format(self=self)
                    #    raise LockWaitAbort(msg)
                    #self._load()
            else:
                if backend.object_exists(self.oid):
                    msg = _("Object created while waiting for lock: {obj}")
                    msg = msg.format(obj=self)
                    self._object_lock.release_lock(lock_caller=lock_caller)
                    raise LockWaitAbort(msg)

        # Add transaction lock if needed. This will prevent the
        # object from being released before the transaction
        # finished.
        if not self.no_transaction:
            if self.full_write_lock:
                transaction = backend.get_transaction()
                if transaction:
                    # Add locked object to transaction.
                    transaction.cache_locked_object(self)
                    # Add transaction lock.
                    self._object_lock.acquire_lock(lock_caller=transaction.lock_caller,
                                                        skip_same_caller=True)

    def release_lock(
        self,
        lock_caller: Union[str,None]=None,
        recursive: bool=False,
        force: bool=False,
        callback: Union[JobCallback,None]=None,
        ):
        """ Release object lock. """
        if self.offline:
            return
        if not self._object_lock:
            return
        # Release lock.
        self._object_lock.release_lock(lock_caller=lock_caller,
                                        force=force)

    def is_locked(self):
        """ Check if the instance is locked. """
        if not self._object_lock:
            return False
        if not self._object_lock.is_locked():
            return False
        if self._object_lock.write:
            return "write"
        else:
            return "read"

@match_class_typing
class OTPmeBaseObject(OTPmeLockObject):
    """ Generic OTPme object. """
    @classmethod
    def get_backup_data(cls, object_id, object_uuid, object_config, file_content):
        return file_content

    @classmethod
    def restore_object_data(cls, object_id, object_uuid, object_data, callback):
        pass

    def __init__(
        self,
        object_config: Union[ObjectConfig,dict,None]=None,
        uuid: Union[str,None]=None,
        no_transaction: bool=False,
        **kwargs,
        ):
        self.incremental_objects = {}
        self.incremental_updates = []
        self.oid = None
        self.uuid = uuid
        self.site = None
        self.site_uuid = None
        self.realm = None
        self.realm_uuid = None
        self.cert = None
        self.key = None
        self.public_key = None
        self.cache_expire = 30
        self.list_attributes = []
        self.dict_attributes = []
        self.template_name = None
        self.template_object = False
        self.handle_key_loading = False
        self.handle_cert_loading = False
        self.handle_public_key_loading = False
        self.handle_private_key_loading = False
        self.origin = None
        self.origin_cache = None

        self.offline = False
        self.create_time = int(time.time())
        self.last_modified = 0
        self.last_modified_by = "API"
        self.last_modified_by_cache = "API"
        self.track_last_used = False
        self._modified = False
        self._cached = False
        self._last_modified_written = False
        self._base_sync_fields = {}
        self._sync_fields = {}
        self._sub_sync_fields = {}
        self.object_config = {}
        self.index_journal = []
        self.acl_journal = []
        self.ldif_journal = []
        self.no_transaction = no_transaction
        self.kwargs_object_config = object_config
        # Version of the object config: of the fields every object of
        # the type has, and of the fields only its sub type has. None
        # for an object without a sub type.
        self.version = 1
        self.sub_version = None
        # Set when loading brought the config up to the versions of
        # this code (see upgrade_object_config()). The stored object is
        # still the old one until somebody writes this one.
        self.config_upgraded = False
        # The versions the stored config has, as (type, sub type), see
        # get_config_versions(). None when they are those of this code:
        # an object that is new, or was written whole. What the index
        # says, see get_stale_version_index().
        self.stored_versions = None
        self.add_properties()
        super().__init__()

    def __setstate__(self, _dict):
        self.__dict__ = _dict
        self.add_properties()

    def add_properties(self):
        # Get object config.
        base_config = self._get_base_config()
        for x in base_config:
            x_type = base_config[x]['type']
            try:
                x_incremental = base_config[x]['incremental']
            except KeyError:
                x_incremental = True
            if not x_incremental:
                continue
            x_var_name = base_config[x]['var_name']
            if x_type == dict:
                prop_getter = self.get_dict_prop_getter(x)
                prop_setter = self.get_dict_prop_setter(x)
                prop = property(prop_getter, prop_setter, None, "Dict property")
                setattr(self.__class__, x_var_name, prop)
                if x not in self.dict_attributes:
                    self.dict_attributes.append(x)
            if x_type == list:
                prop_getter = self.get_list_prop_getter(x)
                prop_setter = self.get_list_prop_setter(x)
                prop = property(prop_getter, prop_setter, None, "List property")
                setattr(self.__class__, x_var_name, prop)
                if x not in self.list_attributes:
                    self.list_attributes.append(x)

        # Get object config from child class.
        object_config = self._get_object_config()
        for x in object_config:
            x_type = object_config[x]['type']
            try:
                x_incremental = object_config[x]['incremental']
            except KeyError:
                x_incremental = True
            if not x_incremental:
                continue
            x_var_name = object_config[x]['var_name']
            if x_type == dict:
                prop_getter = self.get_dict_prop_getter(x)
                prop_setter = self.get_dict_prop_setter(x)
                prop = property(prop_getter, prop_setter, None, "Dict property")
                setattr(self.__class__, x_var_name, prop)
                if x not in self.dict_attributes:
                    self.dict_attributes.append(x)
            if x_type == list:
                prop_getter = self.get_list_prop_getter(x)
                prop_setter = self.get_list_prop_setter(x)
                prop = property(prop_getter, prop_setter, None, "List property")
                setattr(self.__class__, x_var_name, prop)
                if x not in self.list_attributes:
                    self.list_attributes.append(x)

    def get_list_prop_getter(self, attr):
        def prop_getter(self):
            try:
                x_attr = self.incremental_objects[attr]
            except KeyError:
                x_attr = None
            if x_attr:
                return x_attr
            x_attr = IncrementalList(data=[],
                                    key=attr,
                                    incremental_data=self.incremental_updates)
            self.incremental_objects[attr] = x_attr
            return x_attr
        return prop_getter

    def get_list_prop_setter(self, attr):
        def prop_setter(self, _list):
            try:
                cur_attr = self.incremental_objects[attr]
            except KeyError:
                cur_attr = None
            if cur_attr:
                for x in cur_attr:
                    cur_attr.incremental_del(x)
            x_attr = IncrementalList(data=_list,
                                    key=attr,
                                    incremental_data=self.incremental_updates)
            self.incremental_objects[attr] = x_attr
        return prop_setter

    def get_dict_prop_getter(self, attr):
        def prop_getter(self):
            try:
                x_attr = self.incremental_objects[attr]
            except KeyError:
                x_attr = None
            if x_attr:
                return x_attr
            x_attr = IncrementalDict(data={},
                                    key=attr,
                                    incremental_data=self.incremental_updates)
            self.incremental_objects[attr] = x_attr
            return x_attr
        return prop_getter

    def get_dict_prop_setter(self, attr):
        def prop_setter(self, _dict):
            try:
                cur_attr = self.incremental_objects[attr]
            except KeyError:
                cur_attr = None
            x_attr = IncrementalDict(data=_dict,
                                    key=attr,
                                    incremental_data=self.incremental_updates)
            if cur_attr:
                for k in cur_attr:
                    if k in _dict:
                        continue
                    v = cur_attr[k]
                    x_attr.incremental_del(k, v)
            self.incremental_objects[attr] = x_attr
        return prop_setter

    def __repr__(self):
        # We need a string when object is used as dict key!
        return self.__str__()

    def __hash__(self):
        return hash(self.__str__())

    def __str__(self):
        if not self.oid:
            msg = _("Object without OID: {obj_type}: {obj_id}")
            msg = msg.format(obj_type=self.type, obj_id=id(self))
            return msg
        if self.oid.full_oid:
            return self.oid.full_oid
        if self.oid.read_oid:
            return self.oid.read_oid

    def __eq__(self, other):
        if not hasattr(other, "oid"):
            return False
        return self.oid == other.oid

    def __ne__(self, other):
        if not hasattr(other, "oid"):
            return False
        return self.oid != other.oid

    def __lt__(self, other):
        return self.__str__() < other.__str__()

    def __gt__(self, other):
        return self.__str__() > other.__str__()

    def set_variables(self):
        """ To be overridden by child class. """
        return

    def is_template(self):
        return self.template_object

    def reset_modified(self):
        self._modified = False
        self.full_write_lock = False
        self._last_modified_written = False
        self.object_config.reset_modified()

    @property
    def sync_fields(self):
        """ Merge sync fields. """
        # Get base sync fields.
        sync_fields = stuff.copy_object(self._base_sync_fields)
        # Merge object sync fields.
        for peer_type in self._sync_fields:
            if peer_type not in sync_fields:
                sync_fields[peer_type] = {}
            for trust_type in self._sync_fields[peer_type]:
                if trust_type not in sync_fields[peer_type]:
                    sync_fields[peer_type][trust_type] = []
                for x in self._sync_fields[peer_type][trust_type]:
                    if x not in sync_fields[peer_type][trust_type]:
                        sync_fields[peer_type][trust_type].append(x)
        # Merge sub type sync fields.
        for peer_type in self._sub_sync_fields:
            if peer_type not in sync_fields:
                sync_fields[peer_type] = {}
            for trust_type in self._sub_sync_fields[peer_type]:
                if trust_type not in sync_fields[peer_type]:
                    sync_fields[peer_type][trust_type] = []
                for x in self._sub_sync_fields[peer_type][trust_type]:
                    if x not in sync_fields[peer_type][trust_type]:
                        sync_fields[peer_type][trust_type].append(x)
        return sync_fields

    @property
    def size(self):
        if self.object_config is None:
            return 0
        object_size = sys.getsizeof(self.object_config)
        return object_size

    @property
    def checksum(self):
        """ Get object checksum from backend. """
        checksum = self.object_config.checksum
        return checksum

    @property
    def sync_checksum(self):
        """ Get object sync checksum from backend. """
        sync_checksum = self.object_config.sync_checksum
        return sync_checksum

    @property
    def last_used(self):
        """ Get last used timestamp. """
        if not self.track_last_used:
            return
        last_used_timestamp = backend.get_last_used(self.uuid,
                                                object_type=self.type)
        return last_used_timestamp

    @last_used.setter
    def last_used(self, timestamp):
        """ Set last used timestamp. """
        if not self.track_last_used:
            return
        backend.set_last_used(self.oid, self.uuid, timestamp)

    @property
    def last_backup(self):
        """ Get last backup timestamp. """
        values = self.get_index("last_backup")
        if not values:
            return
        return values[0]

    @last_backup.setter
    def last_backup(self, timestamp):
        """ Set last backup timestamp. """
        self.update_index("last_backup", timestamp)
        self._cache()

    @property
    def cache_expire_time(self):
        if self.is_special_object():
            return
        return self.cache_expire

    def _get_object_config(self):
        """ Should be overridden by child class. """
        return {}

    def set_unit(self):
        """ Set objects unit. """
        if self.type not in config.tree_object_types:
            return
        if self.unit_uuid:
            unit_oid = backend.get_oid(self.unit_uuid,
                                        object_type="unit",
                                        instance=True)
            # A unit that is gone, e.g. on a node that was disabled while
            # the unit was moved away: its objects still name the old one
            # until the sync writes them anew. Loaded they have to be, for
            # that sync (and to be removed); the message was made here and
            # then the None was used all the same. What the OID said about
            # the unit stays.
            if not unit_oid:
                log_msg = _("Unknown unit: {obj}: {unit_uuid}", log=True)[1]
                log_msg = log_msg.format(obj=self, unit_uuid=self.unit_uuid)
                logger.warning(log_msg)
                return
            self.unit = unit_oid.rel_path
            return

        if not self.unit:
            return

        result = backend.search(object_type="unit",
                                realm=self.realm,
                                site=self.site,
                                attribute="rel_path",
                                value=self.unit,
                                return_type="oid")
        if not result:
            msg = _("Unknown unit: {unit}")
            msg = msg.format(unit=self.unit)
            raise OTPmeException(msg)

        unit_oid = result[0]
        unit_uuid = backend.get_uuid(unit_oid)
        self.unit = unit_oid.rel_path
        self.unit_uuid = unit_uuid

    def get_sync_relationship(self, peer):
        """ How much of this object the given peer may see. """
        return get_sync_relationship(peer=peer,
                                    object_site_uuid=self.site_uuid,
                                    object_uuid=self.uuid)

    def get_sync_audience(self, peer):
        """ Which view of this object the given peer gets. """
        return get_sync_audience(peer=peer,
                                object_site_uuid=self.site_uuid,
                                object_uuid=self.uuid,
                                object_type=self.type)

    def get_sync_audiences(self):
        """ Every view of this object that needs a checksum of its own.

        What the checksums are built for. A host asks only for what
        sync_fields lists for it; without that entry get_sync_config()
        refuses it, so there is no host view to build.

        Neither the full view nor an untrusted host is among them, see
        SYNC_AUDIENCES.
        """
        audiences = ["node:untrusted"]
        if "host" in self.sync_fields:
            relationships = ["trusted"]
            # Only a host has a view of itself.
            if self.type == "host":
                relationships.append("self")
            for relationship in relationships:
                audiences.append(f"host:{relationship}")
                audiences.append(f"host:{relationship}:sso")
        return audiences

    def get_sync_field_names(self, audience):
        """ The config fields a view is made of. None means all of them. """
        if audience == "full":
            return None
        audience_parts = audience.split(":")
        peer_type = audience_parts[0]
        relationship = audience_parts[1]

        # A host looking at itself is of its own site, so the trusted
        # lists apply, plus what it needs about itself and nobody else.
        extra_fields = []
        if relationship == "self":
            relationship = "trusted"
            extra_fields = list(HOST_SELF_SYNC_FIELDS)

        allowed_fields = ['VERSION', 'SUB_VERSION']
        # Get base sync fields (e.g. UUID, REALM, SITE...)
        try:
            allowed_fields += list(self._base_sync_fields[peer_type][relationship])
        except KeyError:
            pass

        # Get object specific sync fields (e.g. GROUP, TOKENS...)
        try:
            allowed_fields += list(self.sync_fields[peer_type][relationship])
        except KeyError:
            pass

        if audience_parts[2:] == ["sso"]:
            try:
                allowed_fields += list(self.sync_fields[peer_type]['sso_host'])
            except KeyError:
                pass

        allowed_fields += extra_fields

        return allowed_fields

    def reduce_sync_config(self, sync_config, allowed_fields, audience=None):
        """ Drop from a config everything a view does not include. """
        if not allowed_fields:
            return sync_config
        allowed_config_paras = []
        for f in allowed_fields:
            if not f.startswith("CONFIG_PARAMS:"):
                continue
            config_para = f.split(":")[1]
            allowed_config_paras.append(config_para)
        for f in dict(sync_config):
            if allowed_config_paras:
                if f == "CONFIG_PARAMS":
                    config_paras = sync_config[f]
                    for x in dict(config_paras):
                        if x in allowed_config_paras:
                            continue
                        config_paras.pop(x)
                    continue
            if f in allowed_fields:
                continue
            sync_config.pop(f)
        # A field this view does not carry must not come along inside
        # another one either. DESCRIPTION, for one, is written to the
        # LDIF and to the index as well, and leaving those in would hand
        # a peer the description it is not meant to have -- and move the
        # checksum of its view every time somebody edits it.
        for field in MIRRORED_FIELDS:
            if field in allowed_fields:
                continue
            drop_mirrored_field(sync_config, field)
        if audience is not None:
            reduce_sync_index(sync_config, audience, object_type=self.type)
        return sync_config

    def update_sync_checksums(self):
        """ Hash every view of this object, one by one.

        A peer downloads an object when the checksum it is given differs
        from the one it holds. Taken over the whole object, that happens
        whenever anything changes -- including fields the peer never
        receives, which means a download of something it already has.
        So each view is hashed over exactly the fields that view is made
        of, and a peer is given the one of its own view (see
        get_sync_audience()).

        Only the site that owns the object does this. Everywhere else a
        config is passed on as it arrived, checksums and all: a restore,
        a join or a cluster write must not invent new ones, or every
        host would come asking for everything again.

        Returns what has to go into the index journal for them, because
        the checksums are not part of self.index: INDEX travels whole,
        and a peer is only ever given the checksum of its own view.
        """
        # Not ours to say. What we hold of another site is a copy, and a
        # reduced one: hashing its views here would give answers the
        # owner never gave, and the peers we serve would act on them.
        if not self.object_config.is_authoritative():
            return []

        checksum_data = self.object_config.get_checksum_data()
        #try:
        #    stored_checksums = dict(self.object_config['SYNC_CHECKSUMS'])
        #except KeyError:
        #    stored_checksums = {}

        sync_checksums = {}
        for audience in self.get_sync_audiences():
            allowed_fields = self.get_sync_field_names(audience)
            audience_data = stuff.copy_object(checksum_data)
            audience_data = self.reduce_sync_config(audience_data,
                                                    allowed_fields,
                                                    audience=audience)
            audience_data = drop_volatile_fields(audience_data)
            audience_checksum = self.object_config.gen_checksum(audience_data)
            sync_checksums[audience] = audience_checksum

        self.object_config['SYNC_CHECKSUMS'] = sync_checksums
        #self.log_moved_sync_views(stored_checksums, sync_checksums)

        now = time.time_ns()
        index_journal = []
        for audience in sync_checksums:
            index_attribute = f"sync_checksum:{audience}"
            # By name, without a value: a view has one checksum, so
            # dropping the name drops the old one whatever it was.
            index_journal.append([now, 'del', index_attribute])
            index_journal.append([now, 'add', index_attribute,
                                sync_checksums[audience]])
        return index_journal

    def log_moved_sync_views(self, stored_checksums, sync_checksums):
        """ Say which views this write moved, and what moved them.

        A peer that fetches an object again is answering a checksum that
        moved, and the log otherwise says only that it fetched it. What
        moved it is in reach here: the attributes this write changed,
        and the index attributes it touched, which is where a change
        that no view was meant to see comes from -- an index attribute
        rides along in every view whatever the view is made of.

        For deciding which views an index attribute belongs to, so that
        costs a look at a log line instead of an investigation.
        """
        if config.debug_level("sync") < 1:
            return
        moved = []
        for audience in sorted(sync_checksums):
            if stored_checksums.get(audience) == sync_checksums[audience]:
                continue
            moved.append(audience)
        if not moved:
            return
        # Nothing to say for an object that had none: everything moved,
        # because there was nothing to move from.
        if not stored_checksums:
            return
        changed = list(self.object_config.modified_attributes)
        index_attributes = []
        for x_entry in self.index_journal:
            index_attribute = x_entry[2]
            if index_attribute in index_attributes:
                continue
            index_attributes.append(index_attribute)
        log_msg = _("Sync view moved: {oid}: {views} (changed: {changed}) (index: {index})", log=True)[1]
        log_msg = log_msg.format(oid=self.oid,
                                views=", ".join(moved),
                                changed=", ".join(sorted(changed)) or "-",
                                index=", ".join(sorted(index_attributes)) or "-")
        logger.debug(log_msg)

    def get_sync_config(self, peer, object_config=None, peer_versions=None):
        """
        Get object config with fields selected by sync peer type (e.g.
        host or node)

        A caller that has already read the config hands it in. Nothing
        here needs the object to be loaded, only to be identified:
        which fields go to which peer is decided by the class and by the
        sub type, and the sub type is in the config. A sync walks every
        object of a site, and loading each of them to find out what kind
        of thing it is costs more than everything else it does -- see
        backend.get_instance_from_oid(load=False).

        <peer_versions> are the object config versions the code of the
        peer reads, as config.get_config_versions() of that code says.
        A peer that does not say them runs code from before they were
        counted and reads version 1 of everything. None takes the config
        as it is stored. See downgrade_sync_config().
        """
        if object_config is None:
            object_config = backend.read_config(self.oid)
        sync_config = object_config.copy()

        if peer.type != "node":
            if peer.type not in self.sync_fields:
                raise PermissionDenied("Permission denied.")

        # Before the fields are reduced: a step down may need a field
        # the view of the peer leaves out.
        if peer_versions is not None:
            self.downgrade_sync_config(sync_config, peer_versions)

        audience = self.get_sync_audience(peer)

        # Read before reducing: the table of checksums is itself a field
        # that most views do not include. The full view is not in it --
        # it is the whole object, and SYNC_CHECKSUM already says what
        # the whole object is, so nothing has to be put in its place.
        try:
            audience_checksum = sync_config['SYNC_CHECKSUMS'][audience]
        except KeyError:
            audience_checksum = None

        allowed_fields = self.get_sync_field_names(audience)
        if allowed_fields is not None:
            sync_config = self.reduce_sync_config(sync_config,
                                                allowed_fields,
                                                audience=audience)

        # The peer stores SYNC_CHECKSUM of what it gets and compares
        # that value the next time it asks (see write_config()). So what
        # goes out is the checksum of the view it is getting, and a peer
        # never sees the checksum of a view it is not allowed to have.
        if audience_checksum:
            sync_config['SYNC_CHECKSUM'] = audience_checksum

        return sync_config

    def downgrade_sync_config(self, sync_config, peer_versions):
        """ Take a config that goes out to a peer down to what its code reads.

        A host updates its code when it likes, and a node of another
        site with its own site. Handed a config of a version its code
        does not know, it could not load the object.

        The checksum stays the one of the stored version. A peer does
        not work it out itself for an object of another site (see
        ObjectConfig.is_authoritative()), it keeps what comes and
        compares that with the sync list. So it fetches the object again
        when it changes here, and not on every sync because it got
        something else than what is stored. A peer that updates its code
        fetches once what was taken down for it, see
        taken_down_versions() in the client of the sync.

        Raises ConfigDowngradeFailed where a step down is missing.
        """
        sub_type = self.get_config_sub_type(sync_config)
        version = peer_versions.get(self.type, 1)
        sub_version = 1
        if sub_type is not None:
            sub_version = peer_versions.get(f"{self.type}:{sub_type}", 1)
        return self.downgrade_object_config(sync_config,
                                            version=version,
                                            sub_version=sub_version)

    @property
    def _cert(self):
        cert = self._load_cert()
        return cert

    def get_realm(self):
        """ Get realm of this object. """
        if self.type == "realm":
            realm = self.name
        else:
            realm = self.realm
        return realm

    def get_site(self):
        """ Get site of this object. """
        if self.type == "realm":
            site = None
        elif self.type == "site":
            site = self.name
        else:
            site = self.site
        return site

    def _load_cert(self):
        """ Load objects cert. """
        from otpme.lib.classes.data_objects.cert import OTPmeCert
        if not self.handle_cert_loading:
            return
        if not self.cert:
            return
        realm = self.get_realm()
        site = self.get_site()
        cert = OTPmeCert(realm=realm, site=site, cert=self.cert, key=self.key)
        return cert

    @property
    def _cert_public_key(self):
        cert_public_key = self._load_cert_public_key()
        return cert_public_key

    def _load_cert_public_key(self):
        """ Load objects cert. """
        from otpme.lib.classes.data_objects.rsa_key import OTPmeRSAKey
        if not self.handle_cert_loading:
            return
        if not self.cert:
            return
        realm = self.get_realm()
        site = self.get_site()
        cert_public_key = OTPmeRSAKey(realm=realm,
                                    site=site,
                                    key=self._cert.public_key())
        return cert_public_key

    @property
    def _key(self):
        key = self._load_key()
        return key

    def _load_key(self):
        """ Load objects key. """
        from otpme.lib.classes.data_objects.rsa_key import OTPmeRSAKey
        if not self.handle_key_loading:
            return
        if not self.key:
            return
        realm = self.get_realm()
        site = self.get_site()
        cert_private_key = OTPmeRSAKey(realm=realm,
                                        site=site,
                                        key=self.key)
        return cert_private_key

    @property
    def _private_key(self):
        key = self._load_private_key()
        return key

    def _load_private_key(self):
        """ Load objects private key. """
        from otpme.lib.classes.data_objects.rsa_key import OTPmeRSAKey
        if not self.handle_private_key_loading:
            return
        if not self.private_key:
            return
        realm = self.get_realm()
        site = self.get_site()
        private_key = OTPmeRSAKey(realm=realm,
                                site=site,
                                key=self.private_key)
        return private_key

    @property
    def _public_key(self):
        key = self._load_public_key()
        return key

    def _load_public_key(self):
        """ Load objects public key. """
        from otpme.lib.classes.data_objects.rsa_key import OTPmeRSAKey
        if not self.handle_public_key_loading:
            return
        if not self.public_key:
            return
        public_key = OTPmeRSAKey(realm=self.realm,
                                site=self.site,
                                key=self.public_key)
        return public_key

    def _load_object(self):
        """ Do anything to load the object from the object config. """
        # Set variables for use in child classes.
        try:
            self._set_variables()
        except Exception as e:
            log_msg = _("Error loading object variables: {self}: {e}", log=True)[1]
            log_msg = log_msg.format(self=self, e=e)
            logger.critical(log_msg, exc_info=True)
            config.raise_exception()
            return False
        # Set child class variables.
        try:
            self.set_variables()
        except Exception as e:
            log_msg = _("Error to loading child class variables: {obj}: {error}", log=True)[1]
            log_msg = log_msg.format(obj=self, error=e)
            logger.critical(log_msg, exc_info=True)
            return False
        try:
            self._load_key()
        except Exception as e:
            log_msg = _("Failed to load key: {oid}: {error}", log=True)[1]
            log_msg = log_msg.format(oid=self.oid, error=e)
            logger.critical(log_msg)
            return False
        try:
            self._load_cert()
        except Exception as e:
            log_msg = _("Failed to load cert: {oid}: {error}", log=True)[1]
            log_msg = log_msg.format(oid=self.oid, error=e)
            logger.critical(log_msg)
            return False
        try:
            self._load_cert_public_key()
        except Exception as e:
            log_msg = _("Failed to load cert public key: {oid}: {error}", log=True)[1]
            log_msg = log_msg.format(oid=self.oid, error=e)
            logger.critical(log_msg)
            return False
        try:
            self._load_private_key()
        except Exception as e:
            log_msg = _("Failed to load private key: {oid}: {error}", log=True)[1]
            log_msg = log_msg.format(oid=self.oid, error=e)
            logger.critical(log_msg)
            return False
        try:
            self._load_public_key()
        except Exception as e:
            log_msg = _("Failed to load public key: {oid}: {error}", log=True)[1]
            log_msg = log_msg.format(oid=self.oid, error=e)
            logger.critical(log_msg)
            return False

    @load_object()
    def _load(self, no_update: bool=False):
        """ Load object config from backend. """
        # Check for replacement method when beeing offline (e.g. offline tokens)
        read_method = backend.read_config
        if self.offline:
            try:
                read_method = config.offline_methods['read_config'][self.oid.read_oid]
            except Exception:
                pass
        else:
            if not backend.is_available(write=False):
                raise BackendUnavailable("Backend not available.")

        # Check if we got the object config via kwargs.
        object_config = None
        if self.kwargs_object_config:
            object_config = ObjectConfig(object_id=self.oid,
                                object_config=self.kwargs_object_config,
                                encrypted=False)
            self.kwargs_object_config = None

        # Try to get object config from backend.
        if not object_config:
            try:
                object_config = read_method(object_id=self.oid)
            except Exception as e:
                log_msg = _("Error reading object config ({read_method}): {self}: {e}", log=True)[1]
                log_msg = log_msg.format(read_method=read_method, self=self, e=e)
                logger.critical(log_msg, exc_info=True)
                return False
            # Load object config.
            if object_config:
                object_config = ObjectConfig(object_id=self.oid,
                                    object_config=object_config,
                                    encrypted=False)
            if no_update:
                return object_config

        # Cannot load object without data.
        if not object_config:
            return False

        # Bring it up to the versions of this code before anything is
        # read from it. Not caught: a config this code does not
        # understand must not be loaded as if it did.
        stored_versions = self.get_config_versions(object_config)
        self.stored_versions = stored_versions
        modified_attributes = list(object_config.modified_attributes)
        deleted_attributes = list(object_config.deleted_attributes)
        if self.upgrade_object_config(object_config):
            # What is stored is behind this code. Whether it is to be
            # stored anew is for the site to say: as long as the site
            # is at the old version, the upgrade is a matter of this
            # process alone, and the object did not change by it.
            sub_type = self.get_config_sub_type(object_config)
            write_versions = self.get_write_versions(sub_type, object_config)
            if write_versions > stored_versions:
                self.config_upgraded = True
            else:
                object_config.forget_changes_since(modified_attributes,
                                                    deleted_attributes)

        # Set new object config.
        self.object_config = object_config

        return True

    def check_maintenance(self):
        """ Refuse a change to this object while the site is in maintenance.

        See backend.check_maintenance(), which refuses it as well; asked
        here before the change goes any further. An offline object, as
        an offline token, is written to the client and not to the tree.

        What was changed in memory is not stored, so the instance
        leaves the process cache: nobody is to read it as if it were.
        """
        if self.offline:
            return
        try:
            backend.check_maintenance(self.oid, cluster=True)
        except MaintenanceMode:
            cache.clear(object_id=self.oid,
                        cache_type=cache.PROCESS_CACHE,
                        keep_modified=False)
            raise

    def check_maintenance_once(self):
        """ check_maintenance() for a change in memory, once per transaction.

        Every change of an object asked, and each answer loads the site:
        51 times and 7 % of the time of adding a user (measured
        2026-11-21). A change in memory stores nothing. What stores it,
        _write() and backend.write_config(), still asks every time, so a
        site that goes into maintenance during a transaction refuses it
        there, and end_transaction() takes it back as a whole.

        Remembered only for what the answer is about: an object of the
        tree, in a transaction, without an override. For anything else it
        says nothing about the next object.
        """
        transaction = None
        if not self.offline and not self.no_transaction \
        and not config.maintenance_override \
        and self.oid.object_type in config.tree_object_types:
            transaction = backend.get_transaction()
        if transaction is None:
            return self.check_maintenance()
        if transaction.maintenance_checked:
            return
        self.check_maintenance()
        transaction.maintenance_checked = True

    def get_sub_type(self):
        """ The sub type of this object, None if its type has none.

        Every object that has one says it in <type>_type: a token in
        self.token_type, a policy in self.policy_type. Only a
        registered sub type counts: an attribute that merely ends in
        _type is not one.
        """
        sub_type = getattr(self, f"{self.type}_type", None)
        if sub_type not in config.get_sub_object_types(self.type):
            return None
        return sub_type

    def get_config_versions(self, object_config):
        """ The versions a config was written with, as (type, sub type).

        1 for what is not counted yet, and for the sub type of a
        config that has none: that way two of these compare.
        """
        versions = []
        for field in ('VERSION', 'SUB_VERSION'):
            try:
                x_version = object_config[field]
            except KeyError:
                x_version = None
            if x_version is None:
                x_version = 1
            versions.append(x_version)
        return tuple(versions)

    def get_site_config_versions(self, object_config=None):
        """ The versions the site of this object writes configs with.

        Site.config_versions of the site the object is of; of the
        master site of the realm for an object that is of no site, as
        the realm itself. Empty if the site cannot be found, which
        reads as version 1 for everything.

        A site and a realm are asked about themselves while they are
        being loaded, and then the answer is in the config they are
        loaded from and not in the instance yet. That config is handed
        in.
        """
        if self.type == "site":
            if object_config is None:
                config_versions = self.config_versions
            else:
                try:
                    config_versions = object_config['CONFIG_VERSIONS']
                except KeyError:
                    config_versions = None
            return config_versions or {}
        site = None
        site_name = None
        if self.type != "realm":
            site_name = self.oid.site
        if site_name:
            site = backend.get_object(object_type="site",
                                    realm=self.oid.realm,
                                    name=site_name)
        else:
            master_uuid = None
            if self.type == "realm":
                if object_config is None:
                    master_uuid = self.master
                else:
                    try:
                        master_uuid = object_config['MASTER']
                    except KeyError:
                        pass
            else:
                realm = backend.get_object(object_type="realm",
                                        name=self.oid.realm)
                if realm:
                    master_uuid = realm.master
            if master_uuid:
                site = backend.get_object(uuid=master_uuid)
        if not site:
            return {}
        return site.config_versions or {}

    def get_write_versions(self, sub_type, object_config=None):
        """ The versions the site of this object is at, as (type, sub type).

        See Site.config_versions: "otpme-site upgrade" raises them
        after the code of its nodes. Never above what this code
        writes. _load() asks it whether a config it brought up is to
        be stored anew.

        The site is not asked while this code is at version 1: there
        is nothing below it to store.
        """
        code_version = config.get_object_version(self.type)
        code_sub_version = 1
        if sub_type is not None:
            code_sub_version = config.get_sub_object_version(self.type,
                                                            sub_type)
        if code_version == 1 and code_sub_version == 1:
            return (1, 1)
        site_versions = self.get_site_config_versions(object_config)
        version = site_versions.get(self.type, 1)
        sub_version = 1
        if sub_type is not None:
            sub_version = site_versions.get(f"{self.type}:{sub_type}", 1)
        return (min(version, code_version),
                min(sub_version, code_sub_version))

    def check_config_upgraded(self):
        """ Whether the config is to be written whole, in the versions
        the site is at now. Sets config_upgraded if so.

        _load() decides it when the object is loaded. An instance that
        was loaded while the site was behind, and is written after
        "otpme-site upgrade" raised it, wrote only what changed and kept
        the old version: the SSO accessgroup that upgrade 19 wrote, and
        policies changed by the writes of other objects, needed a second
        run of the upgrade. Asked again here, of the site, but only of
        an object that is stored below the versions of this code.
        """
        if self.config_upgraded:
            return True
        stored_versions = self.stored_versions
        if stored_versions is None:
            return False
        sub_type = self.get_config_sub_type(self.object_config)
        code_versions = (config.get_object_version(self.type), 1)
        if sub_type is not None:
            code_versions = (code_versions[0],
                            config.get_sub_object_version(self.type, sub_type))
        if not stored_versions < code_versions:
            return False
        write_versions = self.get_write_versions(sub_type)
        if not write_versions > stored_versions:
            return False
        self.config_upgraded = True
        # Nothing counts as changed since _load() forgot the upgrade
        # (forget_changes_since()), and _write() would store nothing.
        # The version did change: what is stored is behind.
        if 'VERSION' not in self.object_config.modified_attributes:
            self.object_config.modified_attributes.append('VERSION')
        return True

    def get_config_sub_type(self, object_config):
        """ The sub type a config says it is of, None if it has none.

        Read from the config and not from the instance, because this
        is asked before the object is loaded, and by a sync that never
        loads it (see get_sync_config()). A token says it in
        TOKEN_TYPE, a policy in POLICY_TYPE and so on.
        """
        try:
            sub_type = object_config[f"{self.type.upper()}_TYPE"]
        except KeyError:
            return None
        if sub_type not in config.get_sub_object_types(self.type):
            return None
        return sub_type

    def get_config_version_chains(self, object_config):
        """ What is counted in a config, one line for each number.

        The field the version is in, the version this code writes, and
        how the methods that go a step up and a step down are named.
        VERSION first: get_config_versions() and get_write_versions()
        give their two numbers in the same order.
        """
        chains = [(
                'VERSION',
                config.get_object_version(self.type),
                "upgrade_to_{version}",
                "downgrade_to_{version}",
                )]
        sub_type = self.get_config_sub_type(object_config)
        if sub_type is not None:
            chains.append((
                'SUB_VERSION',
                config.get_sub_object_version(self.type, sub_type),
                "sub_upgrade_to_{version}",
                "sub_downgrade_to_{version}",
                ))
        return chains

    def upgrade_object_config(self, object_config):
        """ Bring a config up to the versions this code writes.

        Runs upgrade_to_<n>() for every version between the one the
        config was written with and the one of this code, then the
        same with sub_upgrade_to_<n>() for the fields of the sub type.
        Each of them gets the config and changes it in place.

        A step works on the config it is handed and on nothing else:
        the object is not loaded yet when this runs, and
        get_sync_config() runs the way down on an object that never
        is. It reads and writes with [], pop() and "in", which is what
        an ObjectConfig and a dict have in common.

        A step that is missing is an error. Counting past it would
        write a number over a config nobody brought up to it.

        Returns True if the config was changed.
        """
        upgraded = False
        for field, code_version, up_name, down_name in \
        self.get_config_version_chains(object_config):
            try:
                x_version = object_config[field]
            except KeyError:
                x_version = None
            # Nothing counted yet is the first version.
            if x_version is None:
                x_version = 1
            if x_version > code_version:
                msg = _("Object config is newer than this code: {oid}: {field} {version} > {code_version}")
                msg = msg.format(oid=self.oid,
                                field=field,
                                version=x_version,
                                code_version=code_version)
                raise OTPmeException(msg)
            while x_version < code_version:
                x_version += 1
                method_name = up_name.format(version=x_version)
                method = getattr(self, method_name, None)
                if method is None:
                    msg = _("Missing object config upgrade: {object_type}: {method_name}")
                    msg = msg.format(object_type=self.type,
                                    method_name=method_name)
                    raise OTPmeException(msg)
                method(object_config)
                object_config[field] = x_version
                upgraded = True
        return upgraded

    def downgrade_object_config(self, object_config, version=1, sub_version=1):
        """ Take a config down to the versions a peer runs.

        The other way of upgrade_object_config(): downgrade_to_<n>()
        takes a config of version n+1 to version n, and
        sub_downgrade_to_<n>() does it for the fields of the sub type.

        A step that is missing means there is no way down, and that
        is raised: a peer is better told that it is too old than
        handed a config it will misread.

        Returns True if the config was changed.
        """
        wanted_versions = {
                        'VERSION'       : version,
                        'SUB_VERSION'   : sub_version,
                        }
        downgraded = False
        for field, code_version, up_name, down_name in \
        self.get_config_version_chains(object_config):
            wanted_version = wanted_versions[field]
            try:
                x_version = object_config[field]
            except KeyError:
                x_version = None
            if x_version is None:
                x_version = 1
            while x_version > wanted_version:
                x_version -= 1
                method_name = down_name.format(version=x_version)
                method = getattr(self, method_name, None)
                if method is None:
                    msg = _("Object config cannot be downgraded: {object_type}: {field} {version}")
                    msg = msg.format(object_type=self.type,
                                    field=field,
                                    version=x_version)
                    raise ConfigDowngradeFailed(msg)
                method(object_config)
                object_config[field] = x_version
                downgraded = True
        return downgraded

    def _set_variables(self):
        """ Set instance variables. """
        # Get object config.
        base_config = self._get_base_config()
        # Get object config from child class.
        object_config = self._get_object_config()

        # Handle base object parameters.
        for i in base_config:
            # Make sure we prefer child class config.
            if i in object_config:
                conf = object_config[i]
                object_config.pop(i)
            else:
                conf = base_config[i]
            # Load object config attribute.
            self._config_attribute(attribute=i, conf=conf)

        # Handle child class object parameters.
        for i in object_config:
            conf = object_config[i]
            # Load object config attribute.
            self._config_attribute(attribute=i, conf=conf)

        # Try to get unit.
        #self.set_unit()
        try:
            set_unit_method = getattr(self, "set_unit")
        except Exception:
            set_unit_method = None
        if set_unit_method:
            set_unit_method()

        # Set object path.
        try:
            set_path_method = getattr(self, "set_path")
        except Exception:
            set_path_method = None
        if set_path_method:
            set_path_method()

        return True

    def _config_attribute(
        self,
        attribute: str,
        conf: dict,
        update: bool=False,
        ):
        """ Read/Update object config attribute. """
        # Get required flag.
        try:
            required = conf['required']
        except Exception:
            required = False

        # Get variable name.
        try:
            var_name = conf['var_name']
        except Exception:
            msg = _("Got no variable name for attribute: {attr}")
            msg = msg.format(attr=attribute)
            raise OTPmeException(msg) from None

        # Check if class attribute is a method.
        val = None
        has_attr = False
        is_method = False
        if hasattr(self, var_name):
            has_attr = True
            x = getattr(self, var_name)
            if type(x) == types.MethodType:
                is_method = True

        # Get value.
        if update:
            if has_attr:
                if is_method:
                    val = x()
                else:
                    val = x
                if isinstance(val, IncrementalDict):
                    if not val.modified:
                        return
                    val = val.copy()
                if isinstance(val, IncrementalList):
                    if not val.modified:
                        return
                    val = val.copy()
        else:
            try:
                val = self.object_config.get(attribute, no_headers=True)
            except KeyError:
                try:
                    val = conf['default']
                except KeyError:
                    val = None
            except Exception as e:
                log_msg = _("Failed to read attribute from object config: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                logger.critical(log_msg)
                raise

        # Make sure we use a copy of the value.
        try:
            val = stuff.copy_object(val)
            #val = copy.deepcopy(val)
        except TypeError:
            log_msg = _("Failed to copy attribute value: {attr}", log=True)[1]
            log_msg = log_msg.format(attr=attribute)
            logger.critical(log_msg)
            raise

        # Zero length strings should be None.
        if isinstance(val, str) and len(val) == 0:
            val = None

        # Get value type.
        try:
            type_wanted = conf['type']
        except Exception:
            type_wanted = str
        # Check if we should force value type.
        try:
            force_type = conf['force_type']
        except Exception:
            force_type = False

        # Get compression tag to add.
        try:
            compression = conf['compression']
        except Exception:
            compression = None
        if compression and compression not in config.supported_compression_types:
            msg = _("Got unknown compression type '{compression}' for attribute: {attribute}")
            msg = msg.format(compression=compression, attribute=attribute)
            raise OTPmeException(msg)
        # Get encoding tag to add.
        try:
            encoding = conf['encoding']
        except Exception:
            encoding = None
        if encoding and encoding not in config.supported_encoding_types:
            msg = _("Got unknown encoding type '{encoding}' for attribute: {attribute}")
            msg = msg.format(encoding=encoding, attribute=attribute)
            raise OTPmeException(msg)
        # Get encryption tag to add.
        try:
            encryption = conf['encryption']
        except Exception:
            encryption = None
        if encryption and encryption not in config.supported_encryption_types:
            msg = _("Got unknown encryption type '{encryption} for attribute: {attribute}")
            msg = msg.format(encryption=encryption, attribute=attribute)
            raise OTPmeException(msg)

        # Make sure we en-/decode value as JSON if needed.
        encode_as_json = False
        if compression:
            encode_as_json = True
        if encoding:
            encode_as_json = True
        if encryption:
            encode_as_json = True

        if update:
            # Make sure we got a value of the wanted type.
            type_ok = False
            wanted_types = [type_wanted]
            if isinstance(type_wanted, list):
                wanted_types = type_wanted
            for x_wanted in wanted_types:
                if type(x_wanted) == type \
                or type(x_wanted) == type(str):
                    if isinstance(val, x_wanted):
                        type_ok = True
                        type_wanted = x_wanted
                        break
                    else:
                        if force_type:
                            # None type values will always stay None.
                            if val is None:
                                type_ok = True
                                type_wanted = x_wanted
                                break
                            else:
                                try:
                                    val = x_wanted(val)
                                    type_ok = True
                                    type_wanted = x_wanted
                                    break
                                except Exception:
                                    pass

                elif x_wanted == "uuid":
                    if isinstance(val, str) and stuff.is_uuid(val):
                        type_ok = True
                        type_wanted = x_wanted
                        break

            # If the attribute is None and not required remove it from the
            # current object config.
            if val is None and not required:
                if attribute in self.object_config:
                    self.object_config.pop(attribute)
                return

            if not type_ok:
                msg, log_msg = _("Cannot update. Got wrong value for '{attribute}': {oid}: Wanted: {type_wanted} Got: {val}", log=True)
                msg = msg.format(attribute=attribute, oid=self.oid, type_wanted=type_wanted, val=repr(type(val)))
                log_msg = log_msg.format(attribute=attribute, oid=self.oid, type_wanted=type_wanted, val=repr(type(val)))
                logger.warning(log_msg)
                raise OTPmeException(msg)

            # Make sure we set empty value right.
            if val is None:
                if type_wanted is list:
                    val = []
                if type_wanted is dict:
                    val = {}

            # Get copy of value.
            val = stuff.copy_object(val)
            #val = copy.deepcopy(val)

            # Encode val as JSON.
            if encode_as_json:
                val = json.encode(val)

            # Set object config attribute.
            self.object_config.add(attribute, val,
                                compression=compression,
                                encoding=encoding,
                                encryption=encryption)
        else:
            if encode_as_json:
                try:
                    val = json.decode(val)
                except OTPmeTypeError:
                    pass
            type_ok = False
            wanted_types = [type_wanted]
            if isinstance(type_wanted, list):
                wanted_types = type_wanted
            for x_wanted in wanted_types:
                if x_wanted is list:
                    if isinstance(val, list):
                        type_ok = True
                        type_wanted = x_wanted
                        break
                elif x_wanted is dict:
                    if isinstance(val, dict):
                        type_ok = True
                        type_wanted = x_wanted
                        break
                elif x_wanted == "uuid":
                    if isinstance(val, str) and stuff.is_uuid(val):
                        type_ok = True
                        type_wanted = x_wanted
                        break
                elif type(x_wanted) is type \
                or type(x_wanted) is type(str):
                    if isinstance(val, x_wanted):
                        type_ok = True
                        type_wanted = x_wanted
                        break
                    elif force_type:
                        # None type values will always stay None.
                        if val is None:
                            type_ok = True
                            type_wanted = x_wanted
                            break
                        else:
                            try:
                                val = x_wanted(val)
                                type_ok = True
                                type_wanted = x_wanted
                                break
                            except Exception:
                                pass
                    else:
                        type_ok = False
                else:
                    msg = _("Got unknown value type: {value_type}")
                    msg = msg.format(value_type=type_wanted)
                    raise OTPmeException(msg)

            if not type_ok:
                if val is not None:
                    log_msg = _("Got wrong value for '{attribute}': {oid}: Wanted: {type_wanted} Got: {val}", log=True)[1]
                    log_msg = log_msg.format(attribute=attribute, oid=self.oid, type_wanted=type_wanted, val=repr(type(val)))
                    logger.warning(log_msg)

            # Set class variable.
            if val is None:
                if type_wanted is list:
                    val = []
                if type_wanted is dict:
                    val = {}
            if has_attr and not is_method:
                attr = getattr(self, var_name)
                attr_type = type(attr)
                if attr_type == IncrementalList:
                    attr.set(val)
                elif attr_type == IncrementalDict:
                    try:
                        attr.set(val)
                    except Exception:
                        msg = _("Failed to set value: {attr}: {val}")
                        msg = msg.format(attr=attr, val=val)
                        logger.warning(msg)
                else:
                    setattr(self, var_name, val)

    def update_object_config(self):
        """ Update object config. """
        # Get object config.
        base_config = self._get_base_config()
        # Get object config from child class.
        object_config = self._get_object_config()

        # Handle base object parameters.
        for i in base_config:
            # Make sure we prefer child class config.
            if i in object_config:
                conf = object_config[i]
                object_config.pop(i)
            else:
                conf = base_config[i]
            # Update object config attribute.
            self._config_attribute(attribute=i, conf=conf, update=True)

        # Handle child class object parameters.
        for i in object_config:
            conf = object_config[i]
            # Update object config attribute.
            self._config_attribute(attribute=i, conf=conf, update=True)

    def update_last_modified(
        self,
        update_last_modified_by: bool=True):
        """ Update last modified times. """
        # Set last modified timestamp.
        self.last_modified = int(time.time())
        # Update index.
        self.update_index('last_modified', self.last_modified)
        # Set last last_modified_by: who changed it by hand, the token or
        # "API" for otpme-* --api and the other tools that run as root in
        # API mode (realm init, join, index rebuild). A daemon without a
        # token (e.g. hostd, which writes memberUid of a group) changes
        # the object, but nobody did: last_modified_by stays. The time
        # is set all the same, last_modified tells a change (the checks
        # of auth_user and auth_token, modifyTimestamp for LDAP).
        if update_last_modified_by:
            if config.auth_token:
                modifier = config.auth_token.uuid
                modifier_cache = config.auth_token.rel_path
            elif config.use_api:
                modifier = "API"
                modifier_cache = "API"
            else:
                return
            self.last_modified_by = modifier
            self.last_modified_by_cache = modifier_cache
            # Update index.
            self.update_index('last_modified_by', self.last_modified_by)

    def create_remote_job(self,
        realm: str,
        site: str,
        job_data: dict,
        callback: JobCallback=default_callback,
        ):
        # Load JWT signing key.
        our_site = backend.get_object(uuid=config.site_uuid)
        sign_key = our_site._key

        # Set source site.
        src_realm = config.realm
        src_site = config.site

        # Build JWT.
        jwt_data = {
                'job_data'          : job_data,
                'reason'            : "TREE_JOB",
                }
        _jwt = jwt.encode(payload=jwt_data, key=sign_key, algorithm='RS256')

        object_data = {
                    'src_realm'     : src_realm,
                    'src_site'      : src_site,
                    'dst_realm'     : realm,
                    'dst_site'      : site,
                    'jwt'           : _jwt,
                    }

        # Actually create remote job.
        response = callback.create_remote_job(object_data)

        try:
            status = response['status']
        except KeyError:
            msg = "Response missing status."
            return callback.error(msg)

        try:
            response = response['response']
        except KeyError:
            msg = "Response missing response."
            return callback.error(msg)

        if not status:
            msg = _("Creation of remote job failed: {response}")
            msg = msg.format(response=response)
            return callback.error(msg)

        return callback.ok()

    @check_acls(acls=['touch'])
    @object_lock()
    def touch(self, force: bool=False,
        callback: JobCallback=default_callback, **kwargs):
        msg = _("Touch {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()
        return self._write(update_last_modified_by=False,
                            use_index_journal=False,
                            full_index_update=True,
                            use_acl_journal=False,
                            full_acl_update=True,
                            full_ldif_update=True,
                            callback=callback)

    @object_lock()
    def _write(self,
        cluster: bool=True,
        no_transaction: Union[bool,None]=None,
        wait_for_cluster_writes: bool=True,
        update_last_modified: bool=True,
        update_last_modified_by: bool=True,
        use_index_journal=True,
        full_index_update=False,
        use_acl_journal=True,
        full_acl_update=False,
        use_ldif_journal=True,
        full_ldif_update=False,
        callback: JobCallback=default_callback,
        ):
        """ Write object config to backend. """
        if self.oid is None:
            msg = _("Object misses OID: {self}")
            msg = msg.format(self=self)
            raise OTPmeException(msg)
        if self.uuid is None:
            msg = _("Object misses UUID: {oid}")
            msg = msg.format(oid=self.oid)
            raise OTPmeException(msg)
        if self.type in config.tree_object_types:
            if self.name is None:
                msg = _("Object misses name: {oid}")
                msg = msg.format(oid=self.oid)
                raise OTPmeException(msg)

        if no_transaction is None:
            no_transaction = self.no_transaction

        # Before anything is touched, see backend.check_maintenance().
        if cluster:
            self.check_maintenance()

        if update_last_modified:
            # Update last modified timestamp.
            self.update_last_modified(update_last_modified_by=update_last_modified_by)

        # Process index journal.
        index_journal = []
        if not full_index_update:
            if self.index_journal:
                index_journal = copy.deepcopy(self.index_journal)

        # Process ACL journal.
        acl_journal = []
        if not full_acl_update:
            if self.acl_journal:
                acl_journal = copy.deepcopy(self.acl_journal)

        # Process LDIF journal.
        ldif_journal = []
        if not full_ldif_update:
            if self.ldif_journal:
                ldif_journal = copy.deepcopy(self.ldif_journal)

        # What is in memory is of the versions of this code: a config
        # that was loaded has been brought up to them (see
        # upgrade_object_config()), and an object that is new was
        # built by this code. That is what is stored.
        self.version = config.get_object_version(self.type)
        sub_type = self.get_sub_type()
        if sub_type is not None:
            self.sub_version = config.get_sub_object_version(self.type,
                                                            sub_type)

        # Update object config from variables.
        self.update_object_config()

        # Add incremental update stuff.
        self.object_config['LIST_ATTRIBUTES'] = self.list_attributes
        self.object_config['DICT_ATTRIBUTES'] = self.dict_attributes
        self.object_config['INCREMENTAL_UPDATES'] = list(self.incremental_updates)

        # No need to write unmodified object.
        if not self.object_config.modified:
            return

        # A config that was brought up on load is stored in an older
        # version. It cannot be written in increments: they say what
        # changed in memory, and they would be applied to the stored
        # file (see filetools). The same goes for the journals of the
        # index, the ACLs and the LDIF. So all of it is written whole.
        # That is what "otpme-site upgrade" does, and any write after it
        # of an instance loaded before (see check_config_upgraded()).
        full_data_update = False
        if self.config_upgraded:
            full_data_update = True
            full_index_update = True
            full_acl_update = True
            full_ldif_update = True
            use_index_journal = False
            use_acl_journal = False
            use_ldif_journal = False
            index_journal = []
            acl_journal = []
            ldif_journal = []

        # Hash the views of this object. After the check above, not
        # before it: writing the checksums marks the config modified,
        # and an object nothing changed about would then be written
        # every time somebody asked it to.
        #
        # A full index update takes the checksums out of the config
        # itself (see backends/file/file.py); an incremental one only
        # applies what the journal says, so they have to be said there.
        sync_checksum_journal = self.update_sync_checksums()
        if not full_index_update:
            index_journal += sync_checksum_journal

        log_msg = _("Writing object: {oid}", log=True)[1]
        log_msg = log_msg.format(oid=self.oid)
        logger.debug(log_msg)

        # Check for replacement method when being offline (e.g. offline tokens).
        write_method = backend.write_config
        if self.offline:
            try:
                write_method = config.offline_methods['write_config'][self.oid.read_oid]
            except Exception:
                pass
        elif not backend.is_available():
            raise BackendUnavailable("Backend not available.")

        # Try to write object config to backend.
        try:
            write_method(object_id=self.oid,
                        instance=self,
                        cluster=cluster,
                        wait_for_cluster_writes=wait_for_cluster_writes,
                        no_transaction=no_transaction,
                        full_data_update=full_data_update,
                        full_index_update=full_index_update,
                        use_index_journal=use_index_journal,
                        full_ldif_update=full_ldif_update,
                        use_ldif_journal=use_ldif_journal,
                        full_acl_update=full_acl_update,
                        use_acl_journal=use_acl_journal,
                        index_journal=index_journal,
                        ldif_journal=ldif_journal,
                        acl_journal=acl_journal)
        except Exception as e:
            config.raise_exception()
            msg, log_msg = _("Error writing config for {obj_type} '{oid}': {error}", log=True)
            msg = msg.format(obj_type=self.type, oid=self.oid, error=e)
            log_msg = log_msg.format(obj_type=self.type, oid=self.oid, error=e)
            if config.daemon_mode:
                # When running in daemon mode we never want to raise an exception
                # but log the error and return the status via callback on write
                # failure.
                logger.critical(log_msg)
                return callback.error(msg, raise_exception=False)
            else:
                return callback.error(msg)
        # A full write stored the versions of this code, see above.
        if self.config_upgraded:
            self.stored_versions = None
        self.config_upgraded = False

        # Clear journals only after a successful write so that a
        # transient write failure does not permanently discard the
        # deltas peer nodes still need to apply on retry.
        self.index_journal = []
        self.acl_journal = []
        self.ldif_journal = []
        if self.incremental_updates:
            self.incremental_updates.clear()

        return callback.ok()

    def update_index(
        self,
        key: Union[str,int,float],
        value: Union[str,int,float,None],
        **kwargs,
        ):
        """ Update attribute in object index. """
        self.del_index(key)
        self.add_index(key, value, **kwargs)

    def add_index(
        self,
        key: Union[str,int,float],
        value: Union[str,int,float,None],
        ):
        """ Add attribute to object index.

        Only an attribute that was registered for this object type,
        because the registration is where it is said which views the
        attribute goes to, and an attribute that names no views is
        quietly handed to every peer there is (see reduce_sync_index()).
        Insisting on it here is what keeps that from happening by
        forgetting rather than by choice.

        Registered for the type, not just registered at all: several
        object types set the same attribute and each says its own thing
        about it, so an attribute another type registered says nothing
        about this one. An attribute registered with object_types="all"
        answers for every type, which is what the ones written by a
        method of the base class use.

        An ldif: attribute is exempt. Which of those an object has is
        decided by its extensions, not by this code, and the view it
        belongs to follows the LDIF attribute it mirrors -- so there is
        nothing about it to forget. Only the seven that are searched by
        name are registered, and registering the rest would mean keeping
        a list of every attribute every schema allows.
        """
        check_index_attribute(key, self.type)
        try:
            values = self.index[key]
        except KeyError:
            self.index[key] = []
            values = self.index[key]
        if value in values:
            return
        values.append(value)
        now = time.time_ns()
        self.index_journal.append([now, 'add', key, value])

    def get_index(
        self,
        key: Union[str,int,float],
        ):
        """ Get attribute from object index. """
        try:
            values = self.index[key]
        except KeyError:
            return
        return values

    def set_config_index(self, object_config, key, attribute):
        """ Index <key> with the value of <attribute>, in a config.

        For an upgrade_to_<n>() that puts an attribute into the index:
        a step works on the config and not on the loaded object (see
        upgrade_object_config()), and not every config it brings up is
        written by _write(): the sync writes the config of the instance
        it loaded as it is.

        <attribute> is read as _load() reads it: without its headers,
        and a value that had some was stored as JSON.
        """
        try:
            stored = object_config[attribute]
        except KeyError:
            stored = None
        value = None
        if stored:
            value = ObjectConfig(object_id=self.oid,
                                object_config={attribute: stored},
                                encrypted=False).get(attribute,
                                                    no_headers=True)
            if value != stored:
                try:
                    value = json.decode(value)
                except OTPmeTypeError:
                    pass
        try:
            index = object_config['INDEX']
        except KeyError:
            index = None
        index = dict(index or {})
        index.pop(key, None)
        if value:
            index[key] = [value]
        object_config['INDEX'] = index

    def set_config_acl_inheritance_off(self, object_config):
        """ Switch ACL inheritance off in a config, and in its index.

        For an upgrade_to_<n>(), see set_config_index(): the index of
        the config as well, or a config the sync writes as it is says
        off while the index of the node says on. Not with
        set_config_index(), which leaves a false value out.
        """
        object_config['ACL_INHERITANCE_ENABLED'] = False
        try:
            index = object_config['INDEX']
        except KeyError:
            index = None
        index = dict(index or {})
        index['acl_inheritance_enabled'] = [False]
        object_config['INDEX'] = index

    def del_index(
        self,
        key: Union[str,int,float],
        value: Union[str,int,float,None]=None,
        ):
        """ Remove attribute from object index. """
        try:
            values = self.index[key]
        except KeyError:
            self.index[key] = []
            values = self.index[key]
        if value is not None:
            try:
                values.remove(value)
            except ValueError:
                pass
            now = time.time_ns()
            self.index_journal.append([now, 'del', key, value])
            return
        now = time.time_ns()
        self.index_journal.append([now, 'del', key])
        try:
            self.index.pop(key)
        except KeyError:
            pass

    def add(
        self,
        uuid: Union[str,None]=None,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        write: bool=True,
        **kwargs,
        ):
        """ Should be called from child class to add object. """
        if uuid is not None:
            self.uuid = uuid
        # Origin node this object was created on.
        if not self.offline:
            self.origin = config.uuid
            origin = backend.get_object(uuid=config.uuid)
            if origin:
                self.origin_cache = origin.oid.full_oid
        # Set create time.
        self.create_time = int(time.time())
        # Update index.
        self.update_index('create_time', self.create_time)
        self.update_index('realm_uuid', self.realm_uuid)
        self.update_index('site_uuid', self.site_uuid)
        self.add_index('origin', self.origin)
        if write:
            return self._write(callback=callback)
        return self._cache(callback=callback)

    @backend.transaction
    def delete(
        self,
        force: bool=False,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Delete object from backend. """
        log_msg = _("Deleting object: {oid}", log=True)[1]
        log_msg = log_msg.format(oid=self.oid)
        logger.debug(log_msg)
        # Make sure this object will not be written on cache.flush().
        self._modified = False
        cache.remove_modified_object(self.oid)
        # Delete object.
        try:
            backend.delete_object(object_id=self.oid,
                            cluster=True,
                            no_transaction=self.no_transaction)
        except UnknownObject:
            pass
        except MaintenanceMode:
            raise
        except Exception as e:
            config.raise_exception()
            msg = _("Error removing {obj_type} '{rel_path}': {error}")
            msg = msg.format(obj_type=self.type, rel_path=self.rel_path, error=e)
            return callback.error(msg)

        return callback.ok()

    def update_last_used_time(self):
        """ Update last_used time for this object. """
        if not self.track_last_used:
            return
        log_msg = _("Updating last used timestamp of {obj_type}: {obj}", log=True)[1]
        log_msg = log_msg.format(obj_type=self.type, obj=self)
        logger.debug(log_msg)
        self.last_used = int(time.time())

    def get_last_used_time(self, return_type: str="epoch"):
        """ Get last_used time of this object. """
        last_used = self.last_used
        if return_type == "date":
            try:
                last_used = datetime.datetime.fromtimestamp(last_used)
            except Exception:
                log_msg = _("Invalid last used timestamp: {oid}: {timestamp}", log=True)[1]
                log_msg = log_msg.format(oid=self.oid, timestamp=last_used)
                logger.warning(log_msg, exc_info=True)
        return last_used

    def is_special_object(self, return_true_false: bool=True):
        """ Check if object is a base or internal object. """
        base_object, \
        internal_object = cli.check_special_object(self.type, self.name)
        if not return_true_false:
            return base_object, internal_object
        if base_object:
            return True
        if internal_object:
            return True
        return False

@match_class_typing
class OTPmeObject(OTPmeBaseObject):
    """ Generic OTPme object. """
    # Whether the object may delete itself at a time (auto_delete). Not
    # what holds others: a realm, a site, a unit.
    auto_delete_supported = True

    def __init__(
        self,
        object_id: Union[oid.OTPmeOid,None]=None,
        realm: Union[str,None]=None,
        site: Union[str,None]=None,
        unit: Union[str,None]=None,
        name: Union[str,None]=None,
        path: Union[str,None]=None,
        object_config: Union[ObjectConfig,dict,None]=None,
        template: bool=False,
        dummy: bool=False,
        **kwargs,
        ):
        # Call parent class init.
        super().__init__(object_config=object_config, **kwargs)

        self.unit = None
        self.unit_uuid = None
        # All child objects we locked on acquire_lock(recursive=True).
        self.child_locks = []

        # The resolver this object was added by.
        self.resolver = None
        # The key used by the resolver to identify the object (e.g. on rename)
        self.resolver_key = None
        # The checksum of the object parameters received from the resolver.
        self.resolver_checksum = None

        self.roles = None
        self.tokens = None
        self.nodes = None
        self.hosts = None
        self.devices = None
        self.dynamic_groups = None

        # Make sure we have at least empty ACL variables.
        self._acls = []
        self._value_acls = {}
        self._default_acls = []

        # Not every object has all attributes but all OTPme objects need them,
        # at least set to None.
        self.access_group = None
        self.path = None
        self.rel_path = None
        self._enabled = False
        self.acl_inheritance_enabled = None
        self._extensions = {}
        self.token_owner = None
        self.description = ""
        self.secret = None
        self.secret_format_regex = None
        self.secret_format_warning = None
        self.signable = False
        self.signatures = {}
        self.creator = None
        self.creator_cache = None
        self.template_object = template
        # Temporary disable policy runs.
        self.ignore_policy_types = []

        self.auto_disable = ""
        self.unused_disable = False
        self.auto_disable_start_time = 0.0
        self.auto_delete = ""
        self.unused_delete = False
        self.auto_delete_start_time = 0.0

        self._base_sync_fields = {
                    'host'  : {
                        'trusted'  : [
                            "UUID",
                            "REALM",
                            "SITE",
                            "UNIT",
                            "NAME",
                            "TYPE",
                            "INDEX",
                            "ENABLED",
                            # An LDIF is there to be served over LDAP,
                            # and a host serves none -- it runs hostd
                            # and confd and nothing else. What it does
                            # read of it, nsscache asks the index for
                            # (see HOST_LDIF_INDEX_ATTRIBUTES), and the
                            # extension attributes are only what the
                            # LDIF is built from. For a user of any size
                            # this is the largest thing that travelled.
                            #"LDIF",
                            #"LDIF_ATTRIBUTES",
                            #"EXTENSION_ATTRIBUTES",
                            "POLICIES",
                            "POLICY_OPTIONS",
                            #"CONFIG_PARAMS",
                            "CHECKSUM",
                            "SYNC_CHECKSUM",
                            "SALT",
                            #"INFO",
                            # A host serves no LDAP -- it runs hostd and
                            # confd and nothing else -- so nobody there
                            # reads it. Its copies in the LDIF and in
                            # the index go with it, see MIRRORED_FIELDS.
                            #"DESCRIPTION",
                            "CREATOR",
                            "CREATE_TIME",
                            "LAST_MODIFIED",
                            "LAST_MODIFIED_BY",
                            "LAST_MODIFIED_BY_CACHE",
                            "TEMPLATE",
                            "ORIGIN",
                            "CHANGELOG",
                            ],
                        },

                    'node'  : {
                        # SYNC_CHECKSUMS holds the checksum of every
                        # view of this object. A node needs them all:
                        # it serves the hosts of its own site from what
                        # it synced, so it has to hand on the checksums
                        # of the host views as well. A host gets only
                        # its own, as SYNC_CHECKSUM (get_sync_config()).
                        'untrusted'  : [
                            "SYNC_CHECKSUMS",
                            "UUID",
                            "REALM",
                            "SITE",
                            "UNIT",
                            "NAME",
                            "TYPE",
                            "CERT",
                            "INDEX",
                            "TEMPLATE_INDEX",
                            "LDIF",
                            "LDIF_ATTRIBUTES",
                            "EXTENSION_ATTRIBUTES",
                            "ENABLED",
                            "UNUSED_DISABLE",
                            "AUTO_DISABLE",
                            "AUTO_DISABLE_START_TIME",
                            "POLICIES",
                            "POLICY_OPTIONS",
                            #"CONFIG_PARAMS",
                            "CHECKSUM",
                            "SYNC_CHECKSUM",
                            "SALT",
                            #"INFO",
                            # A node runs ldapd, so it answers LDAP
                            # queries about these objects and needs it.
                            "DESCRIPTION",
                            "CREATOR",
                            "CREATE_TIME",
                            "LAST_MODIFIED",
                            "LAST_MODIFIED_BY",
                            "LAST_MODIFIED_BY_CACHE",
                            "TEMPLATE",
                            "ORIGIN",
                            "CHANGELOG",
                            ],
                        },
                    }

        # We only set realm if subclass is not of type realm.
        if self.type != "realm":
            # Set realm if given or use own.
            if realm:
                self.realm = realm
            else:
                self.realm = config.realm

            if config.realm:
                if self.realm != config.realm:
                    r = backend.get_object(object_type="realm",
                                            name=self.realm)
                    if not r:
                        msg = _("Unknown realm '{realm}'.")
                        msg = msg.format(realm=self.realm)
                        raise OTPmeException(msg)
                    self.realm_uuid = r.uuid
                else:
                    self.realm_uuid = config.realm_uuid

        if object_id:
            self.oid = object_id
            self.realm = object_id.realm
            self.site = object_id.site
            self.unit = object_id.unit
            self.name = object_id.name
            self.path = object_id.path
            self.rel_path = object_id.rel_path
        elif path:
            # Remove tailing slash from path.
            #self.path = re.sub('/$', '', path)
            self.path = path
            # Check path format
            if not oid.check_path(self.type, self.path):
                msg = _("Invalid path: {path}")
                msg = msg.format(path=self.path)
                raise OTPmeException(msg)

            x = oid.resolve_path(self.path, object_type=self.type)
            self.realm = x['realm']
            self.site = x['site']
            self.unit = x['unit']
            self.rel_path = x['rel_path']
            self.name = x['name']
        else:
            self.name = name
            self.realm = realm
            self.site = site
            self.unit = unit
            if not dummy:
                self.set_path()

        if dummy:
            self.oid = oid.get(object_type="user",
                                realm=config.realm,
                                site=config.site,
                                name="dummy")
            return

        # Set default unit if none was given.
        if not self.unit:
            x_type = self.type
            if self.template_object:
                x_type = "template"
            try:
                #self.unit = config.default_units[x_type]
                self.unit = config.get_default_unit(x_type)
            except Exception:
                pass

        # Set unit.
        self.set_unit()

        # Set name using child class method (e.g. to ensure names are
        # lowercase etc.)
        self._set_name(self.name)
        # Set our object ID.
        if not self.oid:
            self.set_oid()

        # Make sure we got a valid OID.
        self.oid.verify()

        # Set object config.
        self.object_config = ObjectConfig(self.oid)

        # We only set site if subclass is not of type site.
        if self.type == "site":
            self.site = None
            self.site_uuid = None
        else:
            # Set site UUID if we have one.
            if self.site and config.site:
                if self.site != config.site:
                    site_oid = oid.get(object_type="site",
                                        realm=self.realm,
                                        name=self.site)
                    if not site_oid:
                        msg = _("Unknown site '{site}'.")
                        msg = msg.format(site=self.site)
                        raise OTPmeException(msg)
                    self.site_uuid = stuff.resolve_oid(site_oid)
                else:
                    self.site_uuid = config.site_uuid

        if not oid.check_name(self.type, self.name):
            msg = _("Invalid name: {name}")
            msg = msg.format(name=self.name)
            raise OTPmeException(msg)

    def set_oid(
        self,
        new_oid: Union[oid.OTPmeOid,None]=None,
        switch_lock: bool=False,
        lock_caller: Union[str,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Set our OID. """
        # Without lock nothing to switch.
        if not self._object_lock:
            switch_lock = False
        if switch_lock and not lock_caller:
            msg = "Need <lock_caller> if <switch_lock=True>."
            raise OTPmeException(msg)
        # Save lock of old OID.
        if switch_lock:
            old_oid = self.oid.read_oid
            old_lock = self._object_lock
            old_lock_callers = list(old_lock.lock_callers)
        # Gen new OID.
        if new_oid is None:
            new_oid = oid.OTPmeOid(object_type=self.type,
                                        realm=self.realm,
                                        site=self.site,
                                        unit=self.unit,
                                        path=self.path,
                                        name=self.name,
                                        full=True)
        # Check if we have to switch the lock to a new OID.
        if switch_lock:
            if new_oid.read_oid != old_oid:
                # Switch lock to new OID.
                try:
                    new_lock = locking.acquire_lock(lock_type=OBJECT_LOCK_TYPE,
                                                lock_id=new_oid.read_oid,
                                                lock_caller=lock_caller,
                                                callback=callback)
                except Exception as e:
                    config.raise_exception()
                    msg = _("Failed to acquire lock of new OID: {new_oid}: {error}")
                    msg = msg.format(new_oid=new_oid.read_oid, error=e)
                    raise OTPmeException(msg) from e
                # Switch lock callers.
                old_lock.lock_callers = list(self._object_lock.lock_callers)
                # Set lock callers of old lock.
                new_lock.lock_callers = old_lock_callers
                # Release old lock.
                old_lock.release_lock(lock_caller=lock_caller)
        # Finally set new OID.
        self.oid = new_oid

    def set_resolver(self, resolver: str):
        """ Set resolver. """
        self.resolver = resolver
        self.update_index('resolver', self.resolver)

    def set_resolver_key(self, resolver_key: str):
        """ Set resolver key. """
        self.resolver_key = resolver_key
        self.update_index('resolver_key', self.resolver_key)

    def set_resolver_checksum(self, resolver_checksum: str):
        """ Set resolver checksum. """
        self.resolver_checksum = resolver_checksum
        self.update_index('resolver_checksum', self.resolver_checksum)

    def _load(self, no_update: bool=False):
        """ Load object config from backend. """
        # Call base class write method.
        result = super()._load()
        # Load object extensions.
        self.load_extensions()
        return result

    def exists(
        self,
        run_policies: bool=True,
        log: bool=True,
        ):
        """ Check if object exists. """
        if self.object_config:
            object_exists = backend.object_exists(self.oid)
        else:
            try:
                object_exists = self._load()
            except Exception as e:
                log_msg = _("Failed to read object config: {obj}: {error}", log=True)[1]
                log_msg = log_msg.format(obj=self, error=e)
                logger.critical(log_msg, exc_info=True)
                raise

        if self.offline:
            return True

        if not object_exists:
            return False

        if run_policies:
            try:
                self.run_policies("exists")
            except BackendUnavailable:
                log_msg = _("Unable to run policies. Backend not available.", log=True)[1]
                logger.debug(log_msg)
            except Exception as e:
                config.raise_exception()
                log_msg = _("Error running 'exists' policy hook: {oid}: {e}", log=True)[1]
                log_msg = log_msg.format(oid=self.oid, e=e)
                logger.warning(log_msg, exc_info=True)

        # Check for auto-disable of object.
        self.check_auto_disable(log=log)

        return True

    @property
    def enabled(self):
        if self.template_object:
            return False
        self.check_auto_disable()
        # Due to be disabled by its own site, see check_auto_disable().
        # An instance cached before this attribute existed has none.
        if getattr(self, "_auto_disable_pending", False):
            return False
        return self._enabled

    @enabled.setter
    def enabled(self, enabled: bool):
        self._enabled = enabled

    @property
    def auto_disable_time(self):
        if not self.auto_disable:
            return 0.0
        auto_disable_time = self.get_auto_disable_time()
        auto_disable_time = datetime.datetime.fromtimestamp(auto_disable_time)
        auto_disable_time = auto_disable_time.strftime('%d.%m.%Y %H:%M:%S')
        return auto_disable_time

    def get_auto_disable_time(self):
        check_time = None
        if self.unused_disable:
            check_time = self.get_last_used_time()
        # Never used counts from when auto disable was set, not from 1970.
        if not check_time:
            check_time = self.auto_disable_start_time
        try:
            # Check if given date string is valid.
            auto_disable_time = units.string2unixtime(self.auto_disable, check_time)
        except Exception as e:
            msg = _("Invalid date string: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        return auto_disable_time

    @property
    def auto_delete_time(self):
        if not self.auto_delete:
            return 0.0
        auto_delete_time = self.get_auto_delete_time()
        auto_delete_time = datetime.datetime.fromtimestamp(auto_delete_time)
        auto_delete_time = auto_delete_time.strftime('%d.%m.%Y %H:%M:%S')
        return auto_delete_time

    def get_auto_delete_time(self):
        """ When the object is to be deleted, see change_auto_delete(). """
        check_time = None
        if self.unused_delete:
            check_time = self.get_last_used_time()
        # Never used counts from when auto delete was set, not from 1970.
        if not check_time:
            check_time = self.auto_delete_start_time
        try:
            auto_delete_time = units.string2unixtime(self.auto_delete, check_time)
        except Exception as e:
            msg = _("Invalid date string: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        return auto_delete_time

    #@property
    #def valid_config_params(self):
    #    """ Get valid config parameters. """
    #    valid_config_params = []
    #    for x in config.valid_config_params:
    #        object_types = config.valid_config_params[x]['object_types']
    #        if self.type not in object_types:
    #            continue
    #        valid_config_params.append(x)
    #    return valid_config_params

    def _get_config_param_start_object(self, parameter):
        """ Where the resolution of the given config parameter starts.

        Normally this is the object itself (object -> unit -> site). But a
        site can list config parameters in 'force_site_config_parameters'; for
        those the resolution starts at the site, so the values configured on
        the objects below it are ignored.
        """
        # The parameter that configures the mechanism cannot be enforced
        # itself (that would recurse).
        if parameter == "force_site_config_parameters":
            return self
        # A site's own values are used anyway, and a realm sits above the
        # sites, so there is nothing to override.
        if self.type in ["realm", "site"]:
            return self
        if not self.site_uuid:
            return self
        site_object = backend.get_object(uuid=self.site_uuid,
                                        object_type="site",
                                        run_policies=False)
        if not site_object:
            return self
        # Read the site's config_params directly (not via
        # get_config_parameter()) to keep this free of recursion.
        try:
            forced_params = site_object.config_params["force_site_config_parameters"]
        except Exception:
            return self
        if not forced_params or parameter not in forced_params:
            return self
        return site_object

    def get_config_parameter(
        self,
        parameter: str,
        recursive: bool=True,
        verify_acls: bool=False,
        apply_getter: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Get config parameter.

        apply_getter: run the registered getter on the stored value. Getters
        turn internal references into human readable ones (e.g. a VLAN UUID
        into "<site>/<name>"), which is what the CLI wants but not what
        callers that need to resolve the referenced object want. Pass False
        to get the raw stored value.
        """
        if _caller != "API":
            # Try to get config parameter.
            try:
                para_data = config.get_config_parameter(parameter)
            except Exception as e:
                return callback.error(str(e))
            # Check if parameter is valid for this object type.
            if _caller == "CLIENT":
                try:
                    object_types = para_data['object_types']
                except Exception:
                    object_types = []
                if self.type not in object_types:
                    msg = _("Config parameter not valid for object type: {parameter}: {object_type}")
                    msg = msg.format(parameter=parameter, object_type=self.type)
                    return callback.error(msg)
        # Verify ACLs. Used on get_config command.
        if verify_acls:
            if not self.verify_acl(f'view:config:{parameter}'):
                msg = denied_msg(self, f'view:config:{parameter}')
                return callback.error(msg)
        value = self._get_config_parameter(parameter,
                                        recursive=recursive,
                                        apply_getter=apply_getter)
        if _caller == "API":
            return value
        callback.send(value)
        return callback.ok()

    def _get_config_parameter(
        self,
        parameter: str,
        recursive: bool=True,
        apply_getter: bool=True,
        ):
        """ The value of one config parameter, and nothing else.

        Whoever asked for it is answered by get_config_parameter(), and
        that one also decides whether they may see it.

        Not cached: reading it costs less than asking the shared cache
        whether a cached value is still good. And a cache has to be
        cleared on every node. It was cleared where the parameter was
        set, so the other nodes went on with the old value.
        """
        para_data = config.get_config_parameter(parameter)
        # Try to get getter.
        try:
            para_getter = para_data['getter']
        except Exception:
            para_getter = None
        if not apply_getter:
            para_getter = None

        # A site can enforce config parameters for all of its objects (see the
        # 'force_site_config_parameters' parameter). For an enforced parameter
        # the resolution starts at the site instead of at this object, so the
        # site's value wins over the ones set on the object or on its units.
        parent_object = self._get_config_param_start_object(parameter)

        value = None
        while True:
            try:
                value = parent_object.config_params[parameter]
                # An empty value (see allow_empty) has nothing for the
                # getter, and a getter that fails on it would make it
                # None here and the walk would go on to the unit.
                if para_getter and not is_empty_value(value):
                    value = para_getter(value)
            except Exception as e:
                value = None

            if value is not None:
                break

            if not recursive:
                break

            # The walk ends at the site. Above it sits the realm, and a
            # realm holds no config parameters for the objects below it.
            if parent_object.type == "site":
                break

            parent_object = parent_object.get_parent_object(run_policies=False)
            if not parent_object:
                break

        return value

    def _check_max_name_len(self, name, callback=default_callback):
        """ Enforce the configurable max_<type>_name_len policy for this
        object type. Returns a callback.error result if the name exceeds
        the limit, else None. Object types that did not register a
        max_<type>_name_len parameter are skipped. Called at add/rename
        time only -- never on load -- so tightening the limit later does
        not break loading of existing objects. """
        param_name = f"max_{self.type}_name_len"
        try:
            para_data = config.get_config_parameter(param_name)
        except NotRegistered:
            return None
        # Resolved value (site/unit inheritance) or the registered default.
        max_len = self.get_config_parameter(param_name)
        if not max_len:
            max_len = para_data['default']
        if max_len and len(name) > max_len:
            msg = _("Name too long: {name} ({length} > {max_len})")
            msg = msg.format(name=name, length=len(name), max_len=max_len)
            return callback.error(msg)
        return None

    def _check_max_text_len(self, param_name, label, text,
        callback=default_callback):
        """ Enforce max_description_len / max_info_len on a new value.
        Returns a callback.error result if the text exceeds the limit,
        else None. Like _check_max_name_len() only called when the value
        changes. """
        para_data = config.get_config_parameter(param_name)
        # Resolved value (site/unit inheritance) or the registered default.
        max_len = self.get_config_parameter(param_name)
        if not max_len:
            max_len = para_data['default']
        if max_len and len(text) > max_len:
            msg = _("{label} too long ({length} > {max_len})")
            msg = msg.format(label=label, length=len(text), max_len=max_len)
            return callback.error(msg)
        return None

    def _get_base_config(self):
        """ Get base object config """
        base_config = {
            'UUID'                      : {
                                            'var_name'      : 'uuid',
                                            'type'          : 'uuid',
                                            'required'      : True,
                                        },

            'TYPE'                      : {
                                            'var_name'      : 'type',
                                            'type'          : str,
                                            'required'      : True,
                                        },

            'NAME'                      : {
                                            'var_name'      : 'name',
                                            'type'          : str,
                                            'required'      : True,
                                        },

            'ENABLED'                   : {
                                            'var_name'      : '_enabled',
                                            'type'          : bool,
                                            'required'      : True,
                                        },

            'UNUSED_DISABLE'            : {
                                            'var_name'      : 'unused_disable',
                                            'type'          : bool,
                                            'required'      : False,
                                        },

            'AUTO_DISABLE'            : {
                                            'var_name'      : 'auto_disable',
                                            'type'          : str,
                                            'required'      : False,
                                        },

            'AUTO_DISABLE_START_TIME'   : {
                                            'var_name'      : 'auto_disable_start_time',
                                            'type'          : float,
                                            'force_type'    : True,
                                            'required'      : False,
                                        },

            # When the object deletes itself, see change_auto_delete().
            'UNUSED_DELETE'             : {
                                            'var_name'      : 'unused_delete',
                                            'type'          : bool,
                                            'required'      : False,
                                        },

            'AUTO_DELETE'               : {
                                            'var_name'      : 'auto_delete',
                                            'type'          : str,
                                            'required'      : False,
                                        },

            'AUTO_DELETE_START_TIME'    : {
                                            'var_name'      : 'auto_delete_start_time',
                                            'type'          : float,
                                            'force_type'    : True,
                                            'required'      : False,
                                        },

            # Members that leave on their own: "<list>:<uuid>" -> when,
            # see set_auto_remove().
            'AUTO_REMOVE'               : {
                                            'var_name'      : 'auto_remove',
                                            'type'          : dict,
                                            'required'      : False,
                                        },

            'LDIF'                      : {
                                            'var_name'      : 'ldif',
                                            'type'          : dict,
                                            'required'      : False,
                                        },

            'LDIF_ATTRIBUTES'           : {
                                            'var_name'      : 'ldif_attributes',
                                            'type'          : list,
                                            'required'      : False,
                                        },

            'EXTENSION_ATTRIBUTES'      : {
                                            'var_name'      : 'extension_attributes',
                                            'type'          : dict,
                                            'required'      : False,
                                        },

            'ACL_INHERITANCE_ENABLED'   : {
                                            'var_name'      : 'acl_inheritance_enabled',
                                            'type'          : bool,
                                            'required'      : False,
                                        },

            'REALM'                     : {
                                            'var_name'      : 'realm_uuid',
                                            'type'          : 'uuid',
                                            'required'      : True,
                                        },

            'SITE'                      : {
                                            'var_name'      : 'site_uuid',
                                            'type'          : 'uuid',
                                            'required'      : True,
                                        },

            'CERT'                      : {
                                            'var_name'      : 'cert',
                                            'type'          : str,
                                            'required'      : False,
                                            'encoding'      : 'BASE64',
                                        },

            'KEY'                       : {
                                            'var_name'      : 'key',
                                            'type'          : str,
                                            'required'      : False,
                                            'encryption'    : config.disk_encryption,
                                        },

            'UNIT'                      : {
                                            'var_name'      : 'unit_uuid',
                                            'type'          : 'uuid',
                                            'required'      : False,
                                        },

            'SECRET'                    : {
                                            'var_name'      : 'secret',
                                            'type'          : str,
                                            'required'      : False,
                                            'encryption'    : config.disk_encryption,
                                        },

            'OBJECT_CLASSES'            : {
                                            'var_name'      : 'object_classes',
                                            'type'          : list,
                                            'required'      : False,
                                        },

            'EXTENSIONS'                : {
                                            'var_name'      : 'extensions',
                                            'type'          : list,
                                            'required'      : False,
                                        },

            'CONFIG_PARAMS'             : {
                                            'var_name'      : 'config_params',
                                            'type'          : dict,
                                            'required'      : False,
                                        },

            'POLICIES'                  : {
                                            'var_name'      : 'policies',
                                            'type'          : list,
                                            'required'      : False,
                                        },

            'POLICY_OPTIONS'            : {
                                            'var_name'      : 'policy_options',
                                            'type'          : dict,
                                            'required'      : False,
                                        },

            'ACLS'                      : {
                                            'var_name'      : 'acls',
                                            'type'          : list,
                                            'required'      : False,
                                        },

            'TEMPLATE'                  : {
                                            'var_name'      : 'template_object',
                                            'type'          : bool,
                                            'required'      : True,
                                        },

            'DESCRIPTION'               : {
                                            'var_name'      : 'description',
                                            'type'          : str,
                                            'required'      : False,
                                        },

            'INFO'                      : {
                                            'var_name'      : 'info',
                                            'type'          : dict,
                                            'required'      : False,
                                        },

            'RESOLVER'                  : {
                                            'var_name'      : 'resolver',
                                            'type'          : "uuid",
                                            'required'      : False,
                                        },

            'RESOLVER_KEY'         : {
                                            'var_name'      : 'resolver_key',
                                            'type'          : str,
                                            'required'      : False,
                                        },

            'RESOLVER_CHECKSUM'         : {
                                            'var_name'      : 'resolver_checksum',
                                            #'type'          : dict,
                                            'type'          : str,
                                            'required'      : False,
                                            #'encoding'      : 'HEX',
                                        },

            'CREATOR'                   : {
                                            'var_name'      : 'creator',
                                            'type'          : str,
                                            'required'      : False,
                                        },

            'CREATOR_CACHE'             : {
                                            'var_name'      : 'creator_cache',
                                            'type'          : str,
                                            'required'      : False,
                                        },

            'CREATE_TIME'               : {
                                            'var_name'      : 'create_time',
                                            'type'          : int,
                                            'required'      : True,
                                        },
            'LAST_MODIFIED'             : {
                                            'var_name'      : 'last_modified',
                                            'type'          : int,
                                            'required'      : True,
                                        },
            'LAST_MODIFIED_BY_CACHE'    : {
                                            'var_name'      : 'last_modified_by_cache',
                                            'type'          : str,
                                            'required'      : False,
                                        },
            'LAST_MODIFIED_BY'          : {
                                            'var_name'      : 'last_modified_by',
                                            'type'          : str,
                                            'required'      : False,
                                        },
            'INDEX'                     : {
                                            'var_name'      : 'index',
                                            'type'          : dict,
                                            'required'      : False,
                                        },
            'ORIGIN'                    : {
                                            'var_name'      : 'origin',
                                            'type'          : 'uuid',
                                            'required'      : False,
                                        },
            'ORIGIN_CACHE'              : {
                                            'var_name'      : 'origin_cache',
                                            'type'          : str,
                                            'required'      : False,
                                        },
            'VERSION'                   : {
                                            'var_name'      : 'version',
                                            'type'          : int,
                                            'required'      : True,
                                        },
            'SUB_VERSION'               : {
                                            'var_name'      : 'sub_version',
                                            'type'          : int,
                                            'required'      : False,
                                        },
            'CHANGELOG'                 : {
                                            'var_name'      : 'changelog',
                                            'type'          : dict,
                                            'required'      : False,
                                        },
            }
        return base_config

    def acquire_lock(
        self,
        lock_caller: str,
        recursive: bool=False,
        skip_same_caller: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Acquire object lock. """
        if self.offline:
            return
        # Call parent class method.
        super().acquire_lock(lock_caller,
                                skip_same_caller=skip_same_caller,
                                callback=callback, **kwargs)
        if not recursive:
            return
        # Acquire child locks.
        self.acquire_child_locks(lock_caller=lock_caller,
                                skip_same_caller=skip_same_caller,
                                callback=callback)

    def acquire_child_locks(
        self,
        lock_caller: str,
        skip_same_caller: bool=False,
        callback: JobCallback=default_callback,
        _caller="API",
        ):
        """ Lock all child objects. """
        # Lock all child objects.
        child_objects = self.get_members(return_type="instance", recursive=True)
        for t in child_objects:
            for x in child_objects[t]:
                x.acquire_lock(lock_caller=lock_caller,
                                skip_same_caller=skip_same_caller,
                                callback=callback)
                self.child_locks.append(x)

    def release_lock(
        self,
        lock_caller: Union[str,None]=None,
        recursive: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Release object lock. """
        # Remove child locks.
        if recursive:
            self.release_child_locks(lock_caller=lock_caller,
                                    callback=callback)
        super().release_lock(lock_caller=lock_caller,
                                                callback=callback, **kwargs)

    def release_child_locks(
        self,
        lock_caller: str,
        callback: JobCallback=default_callback,
        ):
        """ Release lock of all child objects. """
        # Release child objects.
        for x in list(self.child_locks):
            x.release_lock(lock_caller=lock_caller, callback=callback)
            self.child_locks.remove(x)

    def set_path(self):
        """ Set object path and relative path. """
        if self.realm and self.site and self.unit:
            path_parts = [self.realm, self.site]
            path_parts += self.unit.split("/")
            path_parts.append(self.name)
            self.path = f"/{'/'.join(path_parts)}"
        else:
            if self.type == "realm":
                self.path = f"/{self.name}"
            elif self.type == "site":
                self.path = f"/{self.realm}/{self.name}"
            #else:
            #    if self.site:
            #        self.path = f"/{self.realm}/{self.site}/{self.name}"
            #        self.rel_path = self.name

        if self.path and oid.check_path(self.type, self.path):
            self.rel_path = "/".join(self.path.split("/")[3:])

    @property
    def confirmation_policy(self):
        """ The confirmation policy to apply for user requests. """
        if config.auth_token:
            confirmation_policy = config.auth_token.get_config_parameter("confirmation_policy")
        else:
            confirmation_policy = self.get_config_parameter("confirmation_policy")
        return confirmation_policy

    def ask_delete_confirmation(self, force=False, exception=None,
        callback=default_callback):
        """ Ask for delete confirmation based on confirmation_policy.
            Always requires typing the object name.
        """
        if force:
            return True
        if self.confirmation_policy == "force":
            return True
        if exception:
            msg = _("{exception}\nPlease type '{name}' to delete object: ")
            msg = msg.format(exception=exception, name=self.name)
        else:
            msg = _("Please type '{name}' to delete object: ")
            msg = msg.format(name=self.name)
        answer = callback.ask(msg)
        if answer != self.name:
            return False
        return True

    def get_passwords_notice(self):
        """ Say that passwords belong to this object, for its delete.

        They are not deleted with it: a password can belong to more
        than one object, what it holds cannot be made again, and a host
        brought back from the trash has the same UUID and gets them
        back. The UUID stays in the password until its remove_orphans.

        A count and no names: who deletes the object need not be
        allowed to see the passwords.
        """
        passwords = backend.search(object_type="pass",
                                attribute=self.type,
                                value=self.uuid,
                                return_type="uuid")
        if not passwords:
            return None
        msg = _("Passwords that belong to this {object_type} and are kept: {count}")
        msg = msg.format(object_type=self.type, count=len(passwords))
        return msg

    def ask_change_confirmation(self, msg, force=False,
        callback=default_callback):
        """ Ask for change confirmation in paranoid mode. """
        if force:
            return True
        if self.confirmation_policy != "paranoid":
            return True
        answer = callback.ask(msg)
        if str(answer).lower() != "y":
            return False
        return True

    @property
    def auto_sign(self):
        """ If a change of this object gets signed.

        An object that asks for it (auto_sign, through its unit and site)
        gets it, whoever makes the change. Otherwise the one who makes it
        decides with sign_changes: the login token where it says so
        itself, else its user.
        """
        # Disable auto-sign while adding a site.
        if config.site_init:
            return False
        if self.get_config_parameter("auto_sign"):
            return True
        for x_actor in (config.auth_token, config.auth_user):
            if not x_actor:
                continue
            sign_changes = x_actor.get_config_parameter("sign_changes",
                                                        recursive=False)
            if sign_changes is not None:
                return sign_changes
        return False

    @property
    def auto_revoke(self):
        """
        The auto-revoke config parameter to configre if object signatures should
        be revoked automatically on object delete/update.

        Read the way auto_sign is read: the acting token first, and only
        where it says nothing this objects cascade.
        """
        if config.auth_token:
            auto_revoke = config.auth_token.get_config_parameter("auto_revoke",
                                                            recursive=False)
            if auto_revoke is not None:
                return auto_revoke
        return self.get_config_parameter("auto_revoke")

    def get_share_notifications(self):
        """ Whether share notifications should be sent.

        A setting on the acting token itself wins, so a user can turn off
        the notifications caused by their own changes. Everything else
        comes from this objects cascade.
        """
        if config.auth_token:
            value = config.auth_token.get_config_parameter("send_share_notifications",
                                                        recursive=False)
            if value is not None:
                return value
        return self.get_config_parameter("send_share_notifications")

    def acquire_cached_lock(self, callback: JobCallback=default_callback):
        """ Acquire cached lock. """
        self.acquire_lock(lock_caller="cached",
                        skip_same_caller=True,
                        callback=callback)
        # Add object to callback (used after job has finished).
        callback.add_locked_object(self)

    def _cache(self, callback: JobCallback=default_callback):
        """ Mark object changes to be written on next write. """
        # Most commands that change an object end here. Refused now,
        # a change is not kept to be written later.
        self.check_maintenance_once()
        # Mark object as modified.
        self._modified = True
        self._cached = True
        # Add object to cache (used on cache.flush()).
        cache.add_modified_object(self)
        # Add object to callback (used after job has finished).
        if callback is not None:
            callback.add_modified_object(self)
        # Add modified object to transaction.
        if not self.no_transaction:
            transaction = backend.get_transaction()
            if transaction:
                transaction.cache_modified_object(self)
        # Ensure object keeps locked after method call (object_lock decorator!).
        if self.full_write_lock:
            self.acquire_cached_lock(callback=callback)
        return callback.ok()

    def set_changelog(self, text):
        """ Set the immutable 'detail' text of the running command's changelog
        entry.

        Called from within a command method (typically at the branch that
        decides the actual outcome, e.g. share.remove_token with/without
        --keep-share-key) to enrich the changelog entry. The text is stored in
        the immutable 'detail' part of the entry and is NOT editable later. The
        editable part is the user's --changelog comment.
        """
        from otpme.lib import changelog
        changelog.set_pending_detail(text)

    def add_changelog_entry(
        self,
        action=None,
        detail=None,
        comment=None,
        callback: JobCallback=default_callback,
        ):
        """ Append an entry to the object changelog.

        Normally called by the object_changelog decorator. The entry is
        persisted within the running transaction, so a changelog change bumps
        the object checksum and triggers a resync.

            action  : immutable command text of the object_changelog decorator.
            detail  : immutable text set by the method via set_changelog().
            comment : editable text from the user's --changelog option.
        """
        if not action and not detail and not comment:
            return
        if callback is None:
            callback = default_callback
        if config.auth_token:
            changed_by = config.auth_token.rel_path
        else:
            changed_by = "API"
        entry = {
                'time'      : time.time(),
                'by'        : changed_by,
                'action'    : action,
                }
        if detail:
            entry['detail'] = detail
        if comment:
            entry['comment'] = comment
        # Use a unique, order preserving id as key (the changelog is a dict, as
        # incremental_objects cannot track dicts nested in a list).
        entry_id = time.time_ns()
        while str(entry_id) in self.changelog:
            entry_id += 1
        self.changelog[str(entry_id)] = entry
        # NOTE: we intentionally do NOT call self._cache() here. The decorated
        # command already modified the object and marked it for writing; we run
        # inside that same transaction and only append to the in-memory instance
        # (self.changelog), so the entry is persisted by the command's own
        # write. Calling _cache() again would re-add the object to the modified
        # set - fatal for delete/move, where it would rewrite the object (with a
        # stale OID) after its tree location was already removed.
        if action != "add":
            return
        self._cache(callback=callback)

    def changelog_enabled(self):
        """ Whether commands on this object are recorded in the changelog.

        The 'changelog' parameter is resolved via the inheritance chain
        (object -> unit -> site), defaulting to True. A site that wants to
        enforce its own setting for all of its objects adds 'changelog' to its
        'force_site_config_parameters'.
        """
        value = self.get_config_parameter("changelog")
        if value is None:
            return True
        return bool(value)

    @check_acls(['view_public:object'])
    def show_oid(
        self,
        full: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Show the read OID of this object, with full=True the full one. """
        if full:
            return callback.ok(self.oid.full_oid)
        return callback.ok(self.oid.read_oid)

    @check_acls(['view_public:object'])
    def show_uuid(
        self,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Show the UUID of this object. """
        return callback.ok(self.uuid)

    @check_acls(['view:changelog'])
    def show_changelog(
        self,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Show the object changelog. """
        output = []
        for i, entry_id in enumerate(self.changelog):
            entry = self.changelog[entry_id]
            ts = entry.get('time', None)
            try:
                when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))
            except Exception:
                when = str(ts)
            line = "%s: %s: %s: %s" % (i, when,
                                    entry.get('by', ""),
                                    entry.get('action', "") or "")
            detail = entry.get('detail', None)
            if detail:
                line = "%s (%s)" % (line, detail)
            comment = entry.get('comment', None)
            if comment:
                line = "%s [%s]" % (line, comment)
            output.append(line)
        output = "\n".join(output)
        return callback.ok(output, return_value=True)

    def _resolve_changelog_entry(self, entry_id):
        """ Map a display index to a changelog entry key (or None). """
        try:
            idx = int(entry_id)
        except Exception:
            return None
        keys = list(self.changelog)
        if idx < 0 or idx >= len(keys):
            return None
        return keys[idx]

    @check_acls(['edit:changelog'])
    @object_lock()
    @backend.transaction
    @object_changelog("edit changelog entry {entry_id}")
    def edit_changelog(
        self,
        entry_id,
        comment,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Set/change the editable comment of a changelog entry.

        Only the 'comment' part (originally set via --changelog) can be edited.
        The command 'action' and the method 'detail' are immutable.
        """
        entry_key = self._resolve_changelog_entry(entry_id)
        if entry_key is None:
            msg = _("Unknown changelog entry: {entry_id}")
            msg = msg.format(entry_id=entry_id)
            return callback.error(msg)

        msg = _("Edit changelog entry '{entry_id}' of {object_type} '{object_name}'?: ")
        msg = msg.format(entry_id=entry_id,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        # Update the nested field in place (tracked incrementally via dict_path).
        self.changelog[entry_key]['comment'] = comment
        return self._cache(callback=callback)

    @check_acls(['edit:changelog'])
    @object_lock()
    @backend.transaction
    @object_changelog("delete changelog comment {entry_id}")
    def del_changelog(
        self,
        entry_id,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Remove the editable comment of a changelog entry. """
        entry_key = self._resolve_changelog_entry(entry_id)
        if entry_key is None:
            msg = _("Unknown changelog entry: {entry_id}")
            msg = msg.format(entry_id=entry_id)
            return callback.error(msg)
        entry = self.changelog[entry_key]
        if entry.get('comment', None) is None:
            msg = _("Changelog entry has no comment.")
            return callback.error(msg)

        msg = _("Delete comment of changelog entry '{entry_id}' of {object_type} '{object_name}'?: ")
        msg = msg.format(entry_id=entry_id,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        del self.changelog[entry_key]['comment']
        return self._cache(callback=callback)

    @check_acls(['clear:changelog'])
    @object_lock()
    @backend.transaction
    @object_changelog("clear changelog")
    def clear_changelog(
        self,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Delete the complete changelog of the object. """
        if not self.changelog:
            msg = _("Changelog is already empty.")
            return callback.error(msg)

        # Only what is set on the token itself. Its user, units and site
        # would always answer, and the object would never be asked.
        changelog_clearing = None
        if config.auth_token:
            changelog_clearing = config.auth_token.get_config_parameter("allow_changelog_clearing", recursive=False)
        if changelog_clearing is None:
            changelog_clearing = self.get_config_parameter("allow_changelog_clearing")
        if changelog_clearing is None:
            allow_changelog_clearing = False
        else:
            allow_changelog_clearing = changelog_clearing
        if not allow_changelog_clearing:
            msg = _("Changelog clearing not allowed.")
            return callback.error(msg)

        msg = _("Clear complete changelog of {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()
        # Assigning an empty dict records an incremental delete for every entry
        # (dict prop setter), so the cleared changelog syncs correctly.
        self.changelog = {}
        return self._cache(callback=callback)

    @object_lock()
    def _write(
        self,
        no_transaction: bool=False,
        update_last_modified: bool=True,
        update_last_modified_by: bool=True,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Write object config to backend. """
        if not self.offline:
            if not self._object_lock:
                msg = _("Cannot write without object lock: {obj}")
                msg = msg.format(obj=self)
                raise OTPmeException(msg)
            if self._object_lock.outdated:
                msg = _("Cannot write object with expired lock: {obj}")
                msg = msg.format(obj=self)
                return callback.error(msg)

        if config.no_backend_writes:
            if self._cached:
                self._cached = False
                if self.full_write_lock:
                    try:
                        self.release_lock(lock_caller="cached", callback=callback)
                    except Exception:
                        pass
            return callback.ok()

        # Check if we are within a transaction.
        transaction = None
        if not self.no_transaction:
            transaction = backend.get_transaction()

        if transaction is not None:
            if self._last_modified_written:
                update_last_modified = False

        if update_last_modified:
            # Update last modified timestamp.
            self.update_last_modified(update_last_modified_by=update_last_modified_by)
            # Update extensions.
            self.update_extensions("update_modified_timestamp",
                                    callback=callback)

        # Loaded while the site was behind, and it is not any more: it
        # is stored whole, in the versions the site is at. Before the
        # index, which says them.
        self.check_config_upgraded()
        self.update_version_index()

        # Call base class write method.
        write_result = super()._write(update_last_modified=False,
                                        update_last_modified_by=False,
                                        no_transaction=no_transaction,
                                        callback=callback,
                                        **kwargs)
        # Propagate a failed backend write instead of silently
        # clearing self._modified / dropping the object from the
        # modified-cache — otherwise cache.flush() will not retry.
        if write_result is False:
            return write_result

        # Update auth user if needed. There is also some code to update the
        # auth user in OTPmeMgmtP1().
        if self.type == "user":
            if config.auth_user:
                if self.uuid == config.auth_user.uuid:
                    config.auth_user = self

        # Update auth token if needed. There is also some code to update the
        # auth token in OTPmeMgmtP1().
        if self.type == "token":
            if config.auth_token:
                if self.uuid == config.auth_token.uuid:
                    config.auth_token = self

        # Release cache lock.
        if self._cached:
            self._cached = False
            if self.full_write_lock:
                self.release_lock(lock_caller="cached", callback=callback)

        # Handle modified flags.
        if self._modified:
            # Reset modified.
            self._modified = False
            # With an activate transaction we must keep the modified state
            # because the transaction does the final write.
            if transaction:
                # Remember write status for last modified attribute.
                self._last_modified_written = True
            else:
                # Remove object from cache (used on cache.flush()).
                cache.remove_modified_object(self.oid)
                # Reset write status.
                self._transaction_written = False
        return callback.ok()

    def update_version_index(self):
        """ Put the versions this object is stored with into the index.

        "otpme-site upgrade" asks the index for the objects that are
        stored below the versions of the code.

        Only when they are not there as they are: a write is not to
        add two index lines to its journal every time.
        """
        versions = self.get_stale_version_index()
        for key, value in versions.items():
            self.update_index(key, value)

    def get_stale_version_index(self):
        """ The versions the index of this object does not say yet.

        As {index attribute: version}; empty if the index is right.

        Those of this code when the object is written whole: a new one,
        or one whose config was brought up on load and is to be stored
        so (config_upgraded). Otherwise those it was loaded with. While
        the site is behind the code, a write stores only what changed,
        and the stored config keeps its version (see _load()). The index
        said the version of the code all the same, and the upgrade of
        the site, which asks it, passed over the object: two nodes
        enabled before "otpme-site upgrade" stayed at their old version
        on the master, and "otpme-cluster status --diff" showed them.
        """
        sub_type = self.get_sub_type()
        code_versions = (config.get_object_version(self.type), None)
        if sub_type is not None:
            code_versions = (code_versions[0],
                            config.get_sub_object_version(self.type, sub_type))
        stored_versions = self.stored_versions
        if self.config_upgraded or stored_versions is None:
            stored_versions = code_versions
        versions = {'version': stored_versions[0]}
        if sub_type is not None:
            versions['sub_version'] = stored_versions[1]
        stale = {}
        for key, value in versions.items():
            if self.get_index(key) == [value]:
                continue
            stale[key] = value
        return stale

    @check_acls(acls=['export'])
    @audit_log()
    def export_config(
        self,
        run_policies: bool=True,
        password: Union[str,None]=None,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Export object config. """
        if not self.exists():
            msg = _("Object '{oid}' does not exist.")
            msg = msg.format(oid=self.oid)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("export", callback=callback, _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        fake = True
        enc_key = None
        key_salt = None
        if password is not None:
            fake = False
            # Derived through the module that will do the encrypting, not
            # through the generic hash: a key is only a key for the thing
            # that uses it. The generic one hands out a hex string, and
            # FERNET wants 32 base64 bytes, so an export with a password
            # ended in "Fernet key must be 32 url-safe base64-encoded
            # bytes" and no export was ever encrypted.
            #
            # The same module the values are encrypted with below
            # (ObjectConfig.encrypt_object_config asks the type of each
            # value, and that is disk_encryption everywhere), and the
            # same way the master key of a host is derived.
            x = config.disk_encryption_mod.derive_key(password,
                                    hash_type=config.object_export_hash_type)
            enc_key = x['key']
            key_salt = x['salt']

        # Get current object config from backend.
        object_config = backend.read_config(self.oid)
        object_config['OID'] = self.oid.full_oid
        if key_salt:
            object_config['ENC_SALT'] = key_salt

        # Encrypt object config.
        object_config = ObjectConfig(object_id=self.oid,
                                object_config=object_config,
                                encrypted=False)
        encrypted_object_config = object_config.encrypt(enc_key, fake=fake)
        # Encode object config.
        config_string = ujson.dumps(encrypted_object_config, indent=4)
        return callback.ok(config_string, return_value=True)

    def get_members(self, **kwargs):
        """ Dummy method, to be overridden by child class. """
        return []

    def get_parent_uuid(self):
        """ Type and UUID of the parent object of this object.

        Both are part of the object, so nothing is loaded for them. A
        realm has no parent: (None, None).
        """
        if self.type == "realm":
            return None, None
        parent_type = "unit"
        parent_uuid = self.unit_uuid
        if self.type == "site":
            parent_uuid = self.realm_uuid
            parent_type = "realm"
        if self.type == "unit":
            if not self.unit_uuid:
                parent_type = "site"
                parent_uuid = self.site_uuid
        return parent_type, parent_uuid

    def get_parent_object(
        self,
        run_policies: bool=True,
        add_to_cache: bool=True,
        callback: JobCallback=default_callback,
        ):
        """ Get parent object of this object (e.g. its unit). """
        if self.type == "realm":
            return
        parent_type, parent_uuid = self.get_parent_uuid()

        if not parent_uuid:
            msg = _("Unable to get parent object of: {oid}")
            msg = msg.format(oid=self.oid)
            return callback.error(msg)

        parent_object = backend.get_object(uuid=parent_uuid,
                                        object_type=parent_type,
                                        run_policies=run_policies,
                                        add_to_cache=add_to_cache)
        if not parent_object:
            msg = _("Unknown parent object: {parent_uuid}")
            msg = msg.format(parent_uuid=parent_uuid)
            return callback.error(msg)

        return parent_object

    def load_extensions(
        self,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        ):
        """ Preload all extensions for this object. """
        from otpme.lib.extensions import utils
        # Empty extensions stuff.
        self._extensions = {}
        extensions = utils.load_extensions(self.extensions)
        for _e in extensions:
            #_e.load_schema(verbose_level=verbose_level, callback=callback)
            _e.preload(self)
            self._extensions[_e.name] = _e

    @check_acls(acls=['add:extension'])
    @object_lock()
    @audit_log()
    @object_changelog("add extension {extension}")
    def add_extension(
        self,
        extension: str,
        default_attributes: Union[dict,None]=None,
        ignore_missing_attributes: Union[List,None]=None,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add OTPme extension to object. """
        if default_attributes is None:
            default_attributes = {}
        if ignore_missing_attributes is None:
            ignore_missing_attributes = []
        if extension in self.extensions:
            msg = _("Extension already enabled for this object.")
            return callback.error(msg)

        try:
            ext = utils.get_extension(extension)
        except Exception as e:
            config.raise_exception()
            return callback.error(str(e))

        if self.type not in ext.object_types:
            msg = _("Extension '{ext}' not valid for this object type.")
            msg = msg.format(ext=extension)
            return callback.error(msg)

        msg = _("Add extension '{ext}' to {object_type} '{object_name}'?: ")
        msg = msg.format(ext=extension,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_extension",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                config.raise_exception()
                return callback.error(msg)

        for dep_ext in ext.need_extensions:
            if dep_ext not in self.extensions:
                msg = _("Cannot add extension '{ext_name}' that depends on extension {dep_ext}'.")
                msg = msg.format(ext_name=ext.name, dep_ext=dep_ext)
                # FIXME: log user messages?
                #logger.critical(msg)
                return callback.error(msg)

        # Init extension.
        ext.init(self, default_attributes=default_attributes,
                ignore_missing_attributes=ignore_missing_attributes,
                verbose_level=verbose_level, callback=callback)

        # Add extension to object.
        self.extensions.append(extension)
        # Reload extensions.
        self.load_extensions(verbose_level=verbose_level, callback=callback)
        # Update index.
        self.add_index('extension', extension)

        return self._cache(callback=callback)

    @check_acls(acls=['remove:extension'])
    @object_lock()
    @audit_log()
    @object_changelog("remove extension {extension}")
    def remove_extension(
        self,
        extension: str,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Remove OTPme extension from object. """
        if extension not in self.extensions:
            msg = _("Extension not enabled for this object.")
            return callback.error(msg)

        dep_extensions = []
        for e in dict(self._extensions):
            _e = self._extensions[e]
            for dep_ext in _e.need_extensions:
                if dep_ext == extension:
                    dep_extensions.append(e)

        if len(dep_extensions) > 0:
            msg = _("Cannot remove extension '{ext}' needed by: {deps}")
            msg = msg.format(ext=extension, deps=', '.join(dep_extensions))
            # FIXME: log user messages?
            #logger.critical(msg)
            return callback.error(msg)

        msg = _("Remove extension '{ext}' from {object_type} '{object_name}'?: ")
        msg = msg.format(ext=extension,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_extension",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        # Try to clear extension attributes.
        e = self._extensions[extension]
        if not e.clear_extension(self, callback=callback):
            return callback.error()
        # Remove extension from object.
        self.extensions.remove(extension)
        # Reload extensions.
        self.load_extensions(verbose_level=verbose_level, callback=callback)
        # Update index.
        self.del_index('extension', extension)
        return self._cache(callback=callback)

    #@object_lock()
    def update_extensions(
        self,
        hook: str,
        extensions: Union[list,None]=None,
        fail_on_unknown_hook: bool=False,
        **kwargs,
        ):
        """ Update OTPme extensions. """
        # Get callback.
        try:
            callback = kwargs['callback']
        except Exception:
            callback = default_callback
        # Get verbose level.
        try:
            verbose_level = kwargs['verbose_level']
        except Exception:
            verbose_level = 0

        if extensions is None:
            _extensions = list(self._extensions)
        else:
            _extensions = list(extensions)

        # Get child objects to be updated.
        also_update = {}
        for x in _extensions:
            try:
                extension = self._extensions[x]
            except Exception:
                msg = _("Cannot update unknown extension: {oid}: {x}")
                msg = msg.format(oid=self.oid, x=x)
                return callback.error(msg)
            # Check if we have child objects to update.
            try:
                child_types = extension.update_childs[self.type][hook]
            except Exception:
                continue
            # Build list with objects we also need to update.
            update_childs = []
            for child_type in child_types:
                childs = []
                child_hook = child_types[child_type]
                # Asked without an ACL check, because this is the object
                # itself looking for what it has to update, not somebody
                # asking to be shown it. There is nobody to check for
                # anyway: this runs in a daemon with no authenticated
                # token -- and what an ACL check hands back on refusal
                # is False, which the lines below then iterate over.
                if self.type == "unit":
                    childs = self.get_members(object_types=[child_type],
                                                return_type="instance",
                                                recursive=False,
                                                verify_acls=False)
                    childs = childs[child_type]
                if self.type == "role":
                    if child_type == "group":
                        childs = self.get_groups(return_type="instance",
                                                verify_acls=False)
                        role_roles = self.get_roles(parent=True,
                                                recursive=True,
                                                return_type="instance",
                                                verify_acls=False)
                        for role in role_roles:
                            childs += role.get_groups(return_type="instance",
                                                    verify_acls=False)
                if self.type == "user":
                    if child_type == "group":
                        for token_uuid in self.tokens:
                            childs = backend.search(object_type=child_type,
                                                        attribute="token",
                                                        value=token_uuid,
                                                        return_type="instance")
                            token_roles = backend.search(object_type="role",
                                                        attribute="token",
                                                        value=token_uuid,
                                                        return_type="uuid")
                            for role_uuid in token_roles:
                                childs += backend.search(object_type=child_type,
                                                        attribute="role",
                                                        value=role_uuid,
                                                        return_type="instance")
                for child in childs:
                    child_data = (child, child_hook)
                    if child_data in child_types:
                        continue
                    if child.site != config.site:
                        continue
                    update_childs.append(child_data)
            also_update[extension.name] = update_childs

        # Whether a hook ran on this object. Without one nothing of it
        # changed, e.g. a role, whose members the posix extension writes
        # into its groups.
        hooks_run = False
        # Update extensions of this object.
        self.acquire_lock(lock_caller="update_extensions")
        try:
            update_status = True
            for x in _extensions:
                try:
                    extension = self._extensions[x]
                except Exception:
                    msg = _("Cannot update unknown extension: {oid}: {x}")
                    msg = msg.format(oid=self.oid, x=x)
                    return callback.error(msg)
                # Get hook.
                extension_hook = extension.get_hook(self, hook, **kwargs)
                if not extension_hook:
                    if fail_on_unknown_hook:
                        msg = _("Cannot update unknown hook: {oid}: {hook} ({ext_name})")
                        msg = msg.format(oid=self.oid, hook=hook, ext_name=extension.name)
                        return callback.error(msg)
                    continue
                hooks_run = True
                # Logging.
                msg, log_msg = _("Updating extension: {oid}: {ext_name} ({hook})", log=True)
                msg = msg.format(oid=self.oid, ext_name=extension.name, hook=hook)
                log_msg = log_msg.format(oid=self.oid, ext_name=extension.name, hook=hook)
                if config.debug_level("extensions") > 0:
                    logger.debug(log_msg)
                if verbose_level > 2:
                    callback.send(msg)
                # Run extension hook.
                try:
                    update_status = extension_hook(self, **kwargs)
                except Exception as e:
                    log_msg = _("Failed to run extension hook: {ext_name}: {hook}: {e}", log=True)[1]
                    log_msg = log_msg.format(ext_name=extension.name, hook=hook, e=e)
                    logger.warning(log_msg)
                    config.raise_exception()
        finally:
            self.release_lock(lock_caller="update_extensions")

        # Update child objects.
        update_childs = {}
        updated_childs = []
        for x in also_update:
            update_childs = also_update[x]
            for c in update_childs:
                x_child = c[0]
                x_hook = c[1]
                x_result, \
                x_childs = x_child.update_extensions(hook=x_hook, **kwargs)
                if x_result is None:
                    continue
                updated_childs.append(x_child.oid)

        # It was written on every call, also with nothing changed: the
        # nsscache sync of hostd wrote every role it looked at, with a
        # new last_modified and modifyTimestamp each time.
        if not hooks_run:
            return update_status, updated_childs

        self._cache(callback=callback)

        return update_status, updated_childs

    def _add_extension_attribute(
        self,
        extension: str,
        attribute: str,
        value: Union[str,int,float],
        auto_value: bool=False,
        callback: JobCallback=default_callback,
        ):
        """ Add extension attribute. """
        if extension not in self.extension_attributes:
            self.extension_attributes[extension] = {}
        if attribute not in self.extension_attributes[extension]:
            self.extension_attributes[extension][attribute] = {}
        try:
            x_auto = self.extension_attributes[extension][attribute][value]['auto']
        except KeyError:
            x_auto = None
        try:
            x_value = self.extension_attributes[extension][attribute][value]['value']
        except KeyError:
            x_value = None
        if value == x_value:
            if auto_value == x_auto:
                return
        if value not in self.extension_attributes[extension][attribute]:
            self.extension_attributes[extension][attribute][value] = {}
        self.extension_attributes[extension][attribute][value]['value'] = value
        self.extension_attributes[extension][attribute][value]['auto'] = auto_value
        return self._cache(callback=callback)

    def _del_extension_attribute(
        self,
        extension: str,
        attribute: str,
        value: Union[str,int,float,None]=None,
        callback: JobCallback=default_callback,
        ):
        """ Delete extension attribute. """
        if value is None:
            try:
                self.extension_attributes[extension].pop(attribute)
            except KeyError:
                pass
            return self._cache(callback=callback)
        try:
            self.extension_attributes[extension][attribute].pop(value)
        except Exception:
            return
        return self._cache(callback=callback)

    def get_extension_attribute(
        self,
        extension: str,
        attribute: str,
        auto_value: Union[bool,None]=None,
        callback: JobCallback=default_callback,
        ):
        """ Get extension attribute values. """
        # NOTE: We have to handle JSONs inablity to have str dict keys!
        attr_values = []
        try:
            attr_data = dict(self.extension_attributes[extension][attribute])
        except Exception:
            attr_data = {}
        for x in attr_data:
            if auto_value is not None:
                x_auto = attr_data[x]['auto']
                if x_auto != auto_value:
                    continue
            x_val = attr_data[x]['value']
            attr_values.append(x_val)
        return attr_values

    def get_extension_attributes(
        self,
        extension: str,
        auto_value: Union[bool,None]=None,
        callback: JobCallback=default_callback,
        ):
        """ Get extension attributes. """
        try:
            x_attrs = self.extension_attributes[extension]
        except Exception:
            x_attrs = {}
        if auto_value is None:
            return list(x_attrs)
        attr_list = []
        for x_attr in x_attrs:
            x_values = x_attrs[x_attr]
            for x_val in x_values:
                x_auto = x_attrs[x_attr][x_val]['auto']
                if x_auto != auto_value:
                    continue
                attr_list.append(x_attr)
        return attr_list

    @object_lock()
    @object_changelog("add sync user {user_name}")
    def add_sync_user(
        self,
        user_name: str,
        force: bool=False,
        run_policies: bool=True,
        verify_acls: bool=True,
        _caller: str="API",
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Adds user to object. """
        if self.sync_users is None:
            msg = _("Object does not support users.")
            raise OTPmeException(msg)

        if verify_acls:
            if not self.verify_acl("add:sync_user"):
                msg = denied_msg(self, "add:sync_user")
                return callback.error(msg, exception=PermissionDenied)

        user = backend.get_object(object_type="user",
                                    realm=config.realm,
                                    name=user_name)
        if not user:
            msg = _("Unknown user: {user_name}")
            msg = msg.format(user_name=user_name)
            return callback.error(msg)

        if user.uuid in self.sync_users:
            msg = _("User '{user_name}' is already a sync user of {object_type} '{object_name}'.")
            msg = msg.format(user_name=user.name,
                            object_type=self.type,
                            object_name=self.name)
            return callback.error(msg)

        msg = _("Add sync user '{user_name}' to {object_type} '{object_name}'?: ")
        msg = msg.format(user_name=user.name,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                force=force,
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_sync_user",
                                force=force,
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        msg = _("Adding user {user_oid} to {obj_type} {obj_name}.")
        msg = msg.format(user_oid=user.oid, obj_type=self.type, obj_name=self.name)
        callback.send(msg)

        # Add user to this object.
        self.sync_users.append(user.uuid)
        # Update index.
        self.add_index('sync_user', user.uuid)

        return self._cache(callback=callback)

    @object_lock()
    @object_changelog("remove sync user {user_name}")
    def remove_sync_user(
        self,
        user_name: str,
        force: bool=False,
        verify_acls: bool=True,
        run_policies: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Removes user from objects members list. """
        if self.sync_users is None:
            msg = _("Object does not support users.")
            raise OTPmeException(msg)

        if verify_acls:
            if not self.verify_acl("remove:sync_user"):
                msg = denied_msg(self, "remove:sync_user")
                return callback.error(msg, exception=PermissionDenied)

        # A user who is gone is taken out by the UUID, as remove_token()
        # does it for a token.
        user = None
        if stuff.is_uuid(user_name):
            user = backend.get_object(object_type="user", uuid=user_name)
        else:
            user = backend.get_object(object_type="user",
                                    realm=config.realm,
                                    name=user_name)
        if user:
            user_uuid = user.uuid
        elif stuff.is_uuid(user_name) and user_name in self.sync_users:
            user_uuid = user_name
        else:
            msg = _("Unknown user: {user_name}")
            msg = msg.format(user_name=user_name)
            return callback.error(msg)

        if user_uuid not in self.sync_users:
            msg = _("User is not assigned to {obj_type} '{obj_name}'.")
            msg = msg.format(obj_type=self.type, obj_name=self.name)
            return callback.error(msg)

        msg = _("Remove sync user '{user_name}' from {object_type} '{object_name}'?: ")
        msg = msg.format(user_name=user_name,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_sync_user",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        # Remove user from object.
        self.sync_users.remove(user_uuid)
        # Update index.
        self.del_index('sync_user', user_uuid)

        return self._cache(callback=callback)

    def get_role_uuid(
        self,
        role_name: str,
        callback: JobCallback=default_callback,
        ):
        if "/" in role_name:
            search_attribute = "name"
            search_site = role_name.split("/")[0]
            role_name = role_name.split("/")[1]
        else:
            search_attribute = "name"
            search_site = self.site

        result = backend.search(object_type="role",
                                attribute=search_attribute,
                                value=role_name,
                                return_type="uuid",
                                realm=self.realm,
                                site=search_site)
        if not result:
            msg = _("Unknown role: {site}/{role}")
            msg = msg.format(site=search_site, role=role_name)
            return callback.error(msg)

        role_uuid = result[0]

        return role_uuid

    @check_acls(['add:role'])
    @object_lock()
    @cli.check_rapi_opts()
    @audit_log()
    @object_changelog("add role {role_name}")
    def add_role(
        self,
        role_name: Union[str,None]=None,
        role_uuid: Union[str,None]=None,
        auto_remove: Union[str,None]=None,
        return_uuid: bool=False,
        force: bool=False,
        verify_acls: bool=True,
        run_policies: bool=True,
        verbose_level: int=0,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Adds a role to objects member roles list. """
        if self.roles is None:
            msg = _("Object does not support roles.")
            raise OTPmeException(msg)

        if verify_acls:
            if not self.verify_acl("add:role"):
                msg = denied_msg(self, "add:role")
                return callback.error(msg, exception=PermissionDenied)

        try:
            remove_time = self.parse_auto_remove(auto_remove)
        except OTPmeException as e:
            return callback.error(str(e))

        if role_name:
            role_uuid = self.get_role_uuid(role_name, callback=callback)
            # An unknown role was said by get_role_uuid(), which does not
            # stop us: False went on and was added as a role.
            if not role_uuid:
                return callback.error()
        elif not role_uuid:
            msg = "Need <role_name> or <role_uuid>."
            raise OTPmeException(msg)

        if role_uuid in self.roles:
            if remove_time is not None:
                return self.change_member_auto_remove("roles", role_uuid,
                                                    role_name or role_uuid,
                                                    remove_time,
                                                    force=force,
                                                    callback=callback)
            msg = _("Role is already a member of {obj_type} '{obj_name}'.")
            msg = msg.format(obj_type=self.type, obj_name=self.name)
            return callback.error(msg)

        msg = _("Add role '{role_name}' to {object_type} '{object_name}'?: ")
        msg = msg.format(role_name=role_name or role_uuid,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_role",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        if self.type == "role":
            #from otpme.lib.classes.role import get_roles
            # FIXME: Maybe we should check role ACLs here? e.g. check if role
            #        has any view:secret, generate:otp or any other "dangerous" ACL
            #        that allows other users to gain permissions for this role!?
            warn_msg = _("WARNING: Please make sure role ACLs do not allow any privilege escalation when adding a role to a role!")
            callback.send(warn_msg)
            # FIXME: No loop detection anymore. We need to allow loops e.g. REALM_USER role
            #       from siteA in REALM_USER role from siteB.
            ## Detect role loops.
            #child_roles = get_roles(role_uuid=self.uuid,
            #                        recursive=True,
            #                        return_type="uuid")
            ## FIXME: Check if loop detection works fine!!!!        
            ##       This must include check with roles from other sites!!!!!                   
            ##parent_roles = get_roles(role_uuid=self.uuid,
            ##                        recursive=True,
            ##                        parent=True,
            ##                        return_type="uuid")
            #msg = "Loop detected."
            ##if role.uuid in parent_roles:
            ##    return callback.error(msg)
            #if role_uuid in child_roles:
            #    return callback.error(msg)
            # The ACL cache is cleared once the role is written, see
            # backend.outdate_object().

        msg = _("Adding role to {obj_type} '{obj_name}'.")
        msg = msg.format(obj_type=self.type, obj_name=self.name)
        callback.send(msg)

        # Add role to object.
        self.roles.append(role_uuid)
        # Update index.
        self.add_index('role', role_uuid)
        if remove_time:
            self.set_auto_remove("roles", role_uuid, remove_time)

        self._cache(callback=callback)
        if return_uuid:
            return role_uuid
        return callback.ok()

    @check_acls(['remove:role'])
    @object_lock()
    @audit_log()
    @object_changelog("remove role {role_name}")
    def remove_role(
        self,
        role_name: str,
        force: bool=False,
        verify_acls: bool=True,
        run_policies: bool=True,
        verbose_level: int=0,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Removes a role from objects member roles list. """
        if self.roles is None:
            msg = _("Object does not support roles.")
            raise OTPmeException(msg)

        if verify_acls:
            if not self.verify_acl("remove:role"):
                msg = denied_msg(self, "remove:role")
                return callback.error(msg, exception=PermissionDenied)

        # Allow removal of orphan role UUIDs.
        if stuff.is_uuid(role_name):
            role_uuid = role_name
        else:
            if "/" in role_name:
                search_attribute = "name"
                search_site = role_name.split("/")[0]
                role_name = role_name.split("/")[1]
            else:
                search_attribute = "name"
                search_site = self.site

            result = backend.search(object_type="role",
                                    attribute=search_attribute,
                                    value=role_name,
                                    return_type="instance",
                                    realm=self.realm,
                                    site=search_site)
            if not result:
                msg = _("Unknown role: {site}/{role}")
                msg = msg.format(site=search_site, role=role_name)
                return callback.error(msg)

            role = result[0]
            role_uuid = role.uuid

        if role_uuid not in self.roles:
            msg = _("Role is not a member of {obj_type} '{obj_name}'.")
            msg = msg.format(obj_type=self.type, obj_name=self.name)
            return callback.error(msg)

        msg = _("Remove role '{role_name}' from {object_type} '{object_name}'?: ")
        msg = msg.format(role_name=role_name,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_role",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        msg = _("Removing role from {obj_type} '{obj_name}'.")
        msg = msg.format(obj_type=self.type, obj_name=self.name)
        callback.send(msg)

        # Remove role from object.
        self.roles.remove(role_uuid)
        # Update index.
        self.del_index('role', role_uuid)
        self.clear_auto_remove("roles", role_uuid)

        return self._cache(callback=callback)

    def _get_portal_tokens(self, token):
        """ The tokens an SSO portal manages next to <token>.

        Only when <token> is the SSO token of a portal, i.e. carries the
        default_sso_token_name of a site -- empty otherwise. What the
        portal manages carries its prefix, <type>-<realm>-<site>-, the
        same rule the settings page lists them by (see
        OTPmeSsoP1._token_name_prefix()). """
        portal_sites = []
        sites = backend.search(object_type="site",
                                attribute="uuid",
                                value="*",
                                realm=config.realm,
                                return_type="instance")
        for site in sites:
            if site.get_config_parameter("default_sso_token_name") != token.name:
                continue
            portal_sites.append(site.name)
        if not portal_sites:
            return []
        token_user = backend.get_object(object_type="user",
                                        uuid=token.owner_uuid)
        if not token_user:
            return []
        prefixes = tuple(f"{token_type}-{config.realm}-{site_name}-"
                        for site_name in portal_sites
                        for token_type in PORTAL_TOKEN_TYPES)
        portal_tokens = []
        for token_uuid in token_user.tokens:
            if token_uuid == token.uuid:
                continue
            x_token = backend.get_object(object_type="token", uuid=token_uuid)
            if not x_token:
                continue
            if x_token.token_type not in PORTAL_TOKEN_TYPES:
                continue
            if not x_token.name.startswith(prefixes):
                continue
            portal_tokens.append(x_token)
        return portal_tokens

    def _add_portal_tokens(
        self,
        token_path: str,
        skip_portal_token: bool=False,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ After the SSO token of a portal was added, add the tokens the
        portal manages for that user as well, after asking.

        They are further ways into the same SSO login and are meant to
        reach what the SSO token reaches -- the portal gives them its
        memberships when they are created, but an assignment made later
        only lands on the token it names. Each one goes through
        add_token() of this object, so whatever the class does on top
        (scopes, share permissions, signing keys) happens for it too. """
        if skip_portal_token:
            return True
        token = self._get_token_by_path(token_path)
        if not token:
            return True
        portal_tokens = [x for x in self._get_portal_tokens(token)
                        if x.uuid not in self.tokens]
        if not portal_tokens:
            return True
        portal_paths = [x.rel_path for x in portal_tokens]
        if not force:
            msg = _("Also add the tokens the SSO portal manages for '{user}' to {object_type} '{object_name}' ({tokens})?: ")
            msg = msg.format(user=token.owner,
                            object_type=self.type,
                            object_name=self.name,
                            tokens=", ".join(portal_paths))
            answer = callback.ask(msg)
            if str(answer).lower() != "y":
                return True
        kwargs.pop('return_uuid', None)
        for portal_path in portal_paths:
            result = self.add_token(token_path=portal_path,
                                    skip_portal_token=True,
                                    force=True,
                                    callback=callback,
                                    **kwargs)
            if not result:
                msg = _("Failed to add portal token: {token_path}")
                msg = msg.format(token_path=portal_path)
                callback.send(msg)
        return True

    def _remove_portal_tokens(
        self,
        token_path: str,
        skip_portal_token: bool=False,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ After the SSO token of a portal was removed, remove the tokens
        the portal manages for that user as well, after asking. The
        counterpart of _add_portal_tokens(): without it they would keep
        a way into what the SSO token just lost. """
        if skip_portal_token:
            return True
        token = self._get_token_by_path(token_path)
        if not token:
            return True
        portal_tokens = [x for x in self._get_portal_tokens(token)
                        if x.uuid in self.tokens]
        if not portal_tokens:
            return True
        portal_paths = [x.rel_path for x in portal_tokens]
        if not force:
            msg = _("Also remove the tokens the SSO portal manages for '{user}' from {object_type} '{object_name}' ({tokens})?: ")
            msg = msg.format(user=token.owner,
                            object_type=self.type,
                            object_name=self.name,
                            tokens=", ".join(portal_paths))
            answer = callback.ask(msg)
            if str(answer).lower() != "y":
                return True
        for portal_path in portal_paths:
            result = self.remove_token(token_path=portal_path,
                                    skip_portal_token=True,
                                    force=True,
                                    callback=callback,
                                    **kwargs)
            if not result:
                msg = _("Failed to remove portal token: {token_path}")
                msg = msg.format(token_path=portal_path)
                callback.send(msg)
        return True

    def _get_token_by_path(self, token_path):
        """ The token <token_path> names, a user/token path or a UUID,
        or None. """
        if stuff.is_uuid(token_path):
            return backend.get_object(object_type="token", uuid=token_path)
        if "/" not in token_path:
            return None
        token_user = token_path.split("/")[0]
        token_name = token_path.split("/")[1]
        return backend.get_object(object_type="token",
                                realm=config.realm,
                                user=token_user,
                                name=token_name)

    @check_acls(['add:token'])
    @object_lock()
    @audit_log()
    @object_changelog("add token {token_path}")
    def add_token(
        self,
        token_path: str,
        token_options: Union[dict,None]=None,
        login_interfaces: Union[List,None]=None,
        auto_remove: Union[str,None]=None,
        return_uuid: bool=False,
        force: bool=False,
        run_policies: bool=True,
        verify_acls: bool=True,
        auto_sign: Union[bool,None]=None,
        sign: bool=False,
        tags: Union[str,None]=None,
        _caller: str="API",
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Adds a token to objects member tokens list. """
        if login_interfaces is None:
            login_interfaces = []
        if self.tokens is None:
            msg = _("Object does not support tokens.")
            raise OTPmeException(msg)

        if verify_acls:
            if not self.verify_acl("add:token"):
                msg = denied_msg(self, "add:token")
                return callback.error(msg, exception=PermissionDenied)

        if "/" not in token_path:
            msg = _("Invalid token path: {token_path}")
            msg = msg.format(token_path=token_path)
            return callback.error(msg)

        try:
            remove_time = self.parse_auto_remove(auto_remove)
        except OTPmeException as e:
            return callback.error(str(e))

        found_pos = False
        found_neg = False
        for x in login_interfaces:
            if x.startswith("-"):
                i = x[1:]
                found_neg = True
            else:
                i = x
                found_pos = True
            if i not in config.valid_token_login_interfaces:
                msg = _("Unknown login interface: {interface}")
                msg = msg.format(interface=x)
                return callback.error(msg)
        if found_pos and found_neg:
            msg = _("You cannot mix positive/negative interface options.")
            return callback.error(msg)

        # Get token.
        token_user = token_path.split("/")[0]
        token_name = token_path.split("/")[1]
        token = backend.get_object(object_type="token",
                                    realm=config.realm,
                                    user=token_user,
                                    name=token_name)
        if not token:
            msg = _("Unknown token: {token_path}")
            msg = msg.format(token_path=token_path)
            return callback.error(msg)

        token_user = backend.get_object(object_type="user",
                                    uuid=token.owner_uuid)
        if not token_user:
            msg = _("Orphan token: Unknown user: {owner_uuid}")
            msg = msg.format(owner_uuid=token.owner_uuid)
            return callback.error(msg)

        # Only the time changes: no options, signatures or policies.
        if token.uuid in self.tokens and remove_time is not None:
            if not token_options and not login_interfaces:
                return self.change_member_auto_remove("tokens", token.uuid,
                                                    token.rel_path,
                                                    remove_time,
                                                    force=force,
                                                    callback=callback)

        msg = _("Add token '{token_path}' to {object_type} '{object_name}'?: ")
        msg = msg.format(token_path=token_path,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                force=force,
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_token",
                                force=force,
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        # Get current token options.
        try:
            current_opts = self.token_options[token.uuid]
        except Exception:
            current_opts = None

        # Get current token login interfaces.
        try:
            current_login_interfaces = self.token_login_interfaces[token.uuid]
        except Exception:
            current_login_interfaces = None

        # Handle auto sign stuff. Before anything is changed: a token that
        # is refused here must neither be announced as added nor be taken
        # off the object by the remove_token() below.
        if auto_sign is None:
            auto_sign = self.auto_sign

        # A signature the user asked for explicitly (--sign) must not be
        # skipped silently below.
        sign_requested = sign

        if auto_sign:
            sign = True

        # Disable signing if token is not signable.
        if not token.signable:
            if sign_requested:
                msg = _("Token {token_path} is not signable.")
                msg = msg.format(token_path=token.rel_path)
                return callback.error(msg)
            sign = False

        if token.uuid in self.tokens:
            token_modify = False
            exception = AlreadyExists
            msg = _("Token is already assigned to {obj_type} '{obj_name}'.")
            msg = msg.format(obj_type=self.type, obj_name=self.name)
            if current_opts != token_options:
                if token_options:
                    token_modify = True
                    callback.error(msg)
                    msg = _("Would you like to modify current token options? ")

            if current_login_interfaces != login_interfaces:
                if login_interfaces:
                    token_modify = True
                    callback.error(msg)
                    msg = _("Would you like to modify current token login interfaces? ")

            if not token_modify:
                return callback.error(msg, exception=exception)

            if not force:
                answer = callback.ask(msg)
                if answer.lower() != "y":
                    return callback.abort()

            # FIXME: Maybe we should implement removal of signatues as a
            #        separate method later. Currently calling remove_token()
            #        works fine.
            # We already asked the user above, so no need to ask again.
            # The token is added back right below; the portal tokens are
            # not part of that. Nor is its auto remove time, which it
            # keeps unless a new one is given.
            if remove_time is None:
                remove_time = self.get_auto_remove_time("tokens", token.uuid)
            self.remove_token(token_path,
                            ask_confirmation=False,
                            skip_portal_token=True,
                            callback=callback,
                            _caller=_caller,
                            force=force)

        # The ACL cache is cleared once a role is written, see
        # backend.outdate_object().

        msg = _("Adding token {token_path} to {obj_type} {obj_name}.")
        msg = msg.format(token_path=token.rel_path, obj_type=self.type, obj_name=self.name)
        callback.send(msg)

        # Add signature to token.
        if sign:
            if not config.auth_token:
                msg = _("Cannot sign without login token.")
                return callback.error(msg)

            add_tags = []
            if tags:
                add_tags = tags

            if login_interfaces:
                login_interfaces_tag = ":".join(login_interfaces)
                login_interfaces_tag = (f"login_interfaces:{login_interfaces_tag}")
                add_tags.append(login_interfaces_tag)

            # Add login user tag from token.
            user_tag = f"user:{token_user.uuid}"
            add_tags.append(user_tag)

            # Add token options tag. It must hold the options that are
            # actually used (e.g. an option that is not valid for the
            # token type is dropped), else the tag would never match on
            # verification (see ssh.filter_key_options()).
            if token_options:
                from otpme.lib import ssh
                try:
                    valid_opts = ssh.filter_key_options(token_options,
                                            token.valid_token_options)[0]
                except OTPmeException as e:
                    msg = _("Invalid token options: {error}")
                    msg = msg.format(error=e)
                    return callback.error(msg)
                if valid_opts:
                    opts_tag = f"options:{','.join(valid_opts)}"
                    add_tags.append(opts_tag)

            # Add object tags.
            if self.type == "group":
                group_tag = f"group:{self.uuid}"
                add_tags.append(group_tag)

            if self.type == "accessgroup":
                ag_tag = f"accessgroup:{self.uuid}"
                add_tags.append(ag_tag)

            if self.type == "client":
                client_tag = f"client:{self.uuid}"
                add_tags.append(client_tag)

            if self.type == "host":
                host_tag = f"host:{self.uuid}"
                add_tags.append(host_tag)

            if self.type == "node":
                node_tag = f"node:{self.uuid}"
                add_tags.append(node_tag)

            if self.type == "role":
                valid_roles = self.get_roles(return_type="instance",
                                            recursive=True,
                                            parent=True)
                valid_roles.append(self)
                for role in valid_roles:
                    role_tag = f"role:{role.uuid}"
                    if role_tag not in add_tags:
                        add_tags.append(role_tag)
                    role_ags = role.get_access_groups(return_type="instance")
                    for accessgroup in role_ags:
                        ag_tag = f"accessgroup:{accessgroup.uuid}"
                        if ag_tag not in add_tags:
                            add_tags.append(ag_tag)
                    role_groups = role.get_groups(return_type="instance")
                    for group in role_groups:
                        group_tag = f"group:{group.uuid}"
                        if group_tag not in add_tags:
                            add_tags.append(group_tag)

            # Check if a valid signature already exists.
            valid_sign = None
            valid_sign_exists = False
            auth_user_uuid = config.auth_token.owner_uuid
            token_signatures = token.search_sign(user_uuid=auth_user_uuid,
                                                tags=add_tags,
                                                callback=callback,
                                                _caller=_caller)
            try:
                user_signs = token_signatures[auth_user_uuid]
            except Exception:
                user_signs = {}
            for sign_id in user_signs:
                # Get signature object.
                signature = token_signatures[auth_user_uuid][sign_id]
                callback.disable()
                try:
                    valid_sign_exists = token.verify_sign(signature=signature,
                                                            sign_id=sign_id,
                                                            callback=callback)
                except Exception:
                    pass
                callback.enable()
                if valid_sign_exists:
                    valid_sign = user_signs[sign_id]
                    break

            # Use existing signature if present.
            if valid_sign_exists:
                sign_info = valid_sign.get_sign_info()
                sign_info = pprint.pformat(sign_info)
                msg = _("Using existing signature: {signature}")
                msg = msg.format(signature=sign_info)
                callback.send(msg)
            else:
                # Add new signature.
                try:
                    sign_status = token.sign(tags=add_tags,
                                            sign_ref=self.uuid,
                                            force=True,
                                            callback=callback)
                    if sign_status is False:
                        msg = _("Signing error.")
                        raise OTPmeException(msg)
                except Exception as e:
                    config.raise_exception()
                    msg = _("Error signing token: {error}")
                    msg = msg.format(error=e)
                    return callback.error(msg)
                if sign_status is None:
                    return callback.abort()

        # Add token to this object.
        if token.uuid not in self.tokens:
            self.tokens.append(token.uuid)
            # Update index.
            self.add_index('token', token.uuid)
        if token_options:
            self.token_options[token.uuid] = token_options
        if login_interfaces:
            self.token_login_interfaces[token.uuid] = login_interfaces
        if remove_time:
            self.set_auto_remove("tokens", token.uuid, remove_time)

        self._cache(callback=callback)

        if return_uuid:
            return token.uuid
        return callback.ok()

    @check_acls(['remove:token'])
    @object_lock()
    @audit_log()
    @object_changelog("remove token {token_path}")
    def remove_token(
        self,
        token_path: str,
        keep_sign: bool=False,
        force: bool=False,
        verify_acls: bool=True,
        run_policies: bool=True,
        ask_confirmation: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Removes a token from objects member tokens list.

        With ask_confirmation=False the removal confirmation is skipped
        (signature removal is still confirmed). It's for callers that
        already asked the user, e.g. add_token() when modifying the
        token options of an already assigned token.
        """
        if self.tokens is None:
            msg = _("Object does not support tokens.")
            raise OTPmeException(msg)

        if verify_acls:
            if not self.verify_acl("remove:token"):
                msg = denied_msg(self, "remove:token")
                return callback.error(msg, exception=PermissionDenied)

        # Allow removal of orphan token UUIDs. A token that is gone took
        # its signatures with it, so only the UUID is left to remove.
        orphan_uuid = None
        if stuff.is_uuid(token_path):
            token = backend.get_object(object_type="token", uuid=token_path)
            if not token and token_path in self.tokens:
                orphan_uuid = token_path
        else:
            if "/" not in token_path:
                msg = _("Invalid token path: {token_path}")
                msg = msg.format(token_path=token_path)
                return callback.error(msg)
            # Get token.
            token_user = token_path.split("/")[0]
            token_name = token_path.split("/")[1]
            token = backend.get_object(object_type="token",
                                        realm=config.realm,
                                        user=token_user,
                                        name=token_name)
        if orphan_uuid:
            token_uuid = orphan_uuid
            token_rel_path = orphan_uuid
        elif not token:
            msg = _("Unknown token: {token_path}")
            msg = msg.format(token_path=token_path)
            return callback.error(msg)
        else:
            token_uuid = token.uuid
            token_rel_path = token.rel_path

        if token_uuid not in self.tokens:
            msg = _("Token is not assigned to {obj_type} '{obj_name}'.")
            msg = msg.format(obj_type=self.type, obj_name=self.name)
            return callback.error(msg)

        if ask_confirmation:
            msg = _("Remove token '{token_path}' from {object_type} '{object_name}'?: ")
            msg = msg.format(token_path=token_rel_path,
                            object_type=self.type,
                            object_name=self.name)
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_token",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        # Remove signature from token.
        if not keep_sign and not orphan_uuid:
            # Search token signatures that where signed for this object.
            token_signatures = token.search_sign(sign_object=self.uuid,
                                                callback=callback,
                                                _caller=_caller)
            for user_uuid in token_signatures:
                user_oid = backend.get_oid(object_type="user", uuid=user_uuid)
                for sign_id in token_signatures[user_uuid]:
                    signature = token_signatures[user_uuid][sign_id]

                    sign_info = signature.get_sign_info()
                    sign_info = pprint.pformat(sign_info)
                    msg = _("Remove signature?\n{user}:\n{signature}\n[y/n] ")
                    msg = msg.format(user=user_oid, signature=sign_info)
                    if not self.ask_change_confirmation(msg, force=force, callback=callback):
                        continue
                    # By its sign_id only, as the other callers do. The
                    # tags of the signature carry UUIDs, and del_sign()
                    # takes tags from the command line as names: with
                    # _caller CLIENT it looked for a realm named after the
                    # UUID, failed, and the signature stayed.
                    token.del_sign(user_uuid=user_uuid,
                                    sign_id=sign_id,
                                    force=True,
                                    run_policies=run_policies,
                                    _caller=_caller,
                                    callback=callback)

        msg = _("Removing token {token_path} from {obj_type} {obj_name}.")
        msg = msg.format(token_path=token_rel_path, obj_type=self.type, obj_name=self.name)
        callback.send(msg)

        # Remove token from object. Not every object type that holds
        # tokens has options for them (AttributeError), and one that
        # has may hold none for this token (KeyError).
        self.tokens.remove(token_uuid)
        try:
            self.token_options.pop(token_uuid)
        except (AttributeError, KeyError):
            pass
        try:
            self.token_login_interfaces.pop(token_uuid)
        except (AttributeError, KeyError):
            pass
        # Update index.
        self.del_index('token', token_uuid)
        self.clear_auto_remove("tokens", token_uuid)

        return self._cache(callback=callback)

    def get_host_uuid(self, host_name: str):
        """ Get the UUID of a host given by its name.

        Host names are unique in the realm (see OTPmeHost.add()), so
        the name alone is looked for in all of its sites. Returns None
        for a host that does not exist.
        """
        result = backend.search(object_type="host",
                                attribute="name",
                                value=host_name,
                                return_type="uuid",
                                realm=self.realm)
        if not result:
            return None
        return result[0]

    @check_acls(['add:host'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("add host {host_name}")
    def add_host(
        self,
        host_name: Union[str,None]=None,
        host_uuid: Union[str,None]=None,
        auto_remove: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Adds a host to this object. """
        if self.hosts is None:
            msg = _("Object does not support hosts.")
            raise OTPmeException(msg)

        try:
            remove_time = self.parse_auto_remove(auto_remove)
        except OTPmeException as e:
            return callback.error(str(e))

        if not host_uuid:
            host_uuid = self.get_host_uuid(host_name)
            if not host_uuid:
                msg = _("Host does not exist: {host_name}")
                msg = msg.format(host_name=host_name)
                return callback.error(msg)

        if host_uuid in self.hosts:
            if remove_time is not None:
                return self.change_member_auto_remove("hosts", host_uuid,
                                                    host_name or host_uuid,
                                                    remove_time,
                                                    force=force,
                                                    callback=callback)
            msg = _("Host is already assigned to {obj_type} '{obj_name}'.")
            msg = msg.format(obj_type=self.type, obj_name=self.name)
            return callback.error(msg)

        msg = _("Add host '{host_name}' to {object_type} '{object_name}'?: ")
        msg = msg.format(host_name=host_name or host_uuid,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_host",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # Append host UUID to hosts.
        self.hosts.append(host_uuid)
        # Update index.
        self.add_index("host", host_uuid)
        if remove_time:
            self.set_auto_remove("hosts", host_uuid, remove_time)
        return self._cache(callback=callback)

    @check_acls(['remove:host'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("remove host {host_name}")
    def remove_host(
        self,
        host_name: Union[str,None]=None,
        host_uuid: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Removes a host from this object.

        The host may be given by UUID, or by its name, which is unique
        in the realm.
        """
        if self.hosts is None:
            msg = _("Object does not support hosts.")
            raise OTPmeException(msg)

        if not host_uuid:
            host_uuid = self.get_host_uuid(host_name)
        # A host that is gone has no name to be found by: it is taken
        # out by its UUID, as remove_token() does it for a token.
        if not host_uuid and host_name and stuff.is_uuid(host_name):
            host_uuid = host_name
        host = None
        if host_uuid:
            host = backend.get_object(object_type="host", uuid=host_uuid)
        if host:
            host_uuid = host.uuid
            host_label = host.name
        elif host_uuid and host_uuid in self.hosts:
            host_label = host_uuid
        else:
            msg = _("Host does not exist: {host_name}")
            msg = msg.format(host_name=host_name or host_uuid)
            return callback.error(msg)

        if host_uuid not in self.hosts:
            msg = _("Host not in {object_type}.")
            msg = msg.format(object_type=self.type)
            return callback.error(msg)

        msg = _("Remove host '{host_name}' from {object_type} '{object_name}'?: ")
        msg = msg.format(host_name=host_label,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_host",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # Remove host UUID from object.
        self.hosts.remove(host_uuid)
        # Update index.
        self.del_index("host", host_uuid)
        self.clear_auto_remove("hosts", host_uuid)
        return self._cache(callback=callback)

    @cli.check_rapi_opts()
    @check_acls(acls=['view:hosts'])
    def list_hosts(
        self,
        **kwargs,
        ):
        """ Return list with all hosts assigned to this object. """
        return self.get_hosts(**kwargs)

    def get_hosts(
        self,
        return_type: str="name",
        _caller: str="API",
        skip_disabled: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Return list with all hosts assigned to this object. """
        if self.hosts is None:
            msg = _("Object does not support hosts.")
            raise OTPmeException(msg)

        result = []
        if not self.hosts:
            return result

        search_attr = {}
        if skip_disabled:
            search_attr['enabled'] = {}
            search_attr['enabled']['value'] = True
        # The name alone, also for a host of another site: host names
        # are unique in the realm (see get_host_uuid()).
        # The search hands back what return_type names, a name, a UUID,
        # an OID or the instance, as a list. (With return_attributes it
        # would give a list of the values for a single attribute, not a
        # dict by UUID, and no instance at all.)
        result = backend.search(object_type="host",
                                attribute="uuid",
                                values=self.hosts,
                                attributes=search_attr,
                                return_type=return_type)
        # By str: an instance or an OID does not sort by itself.
        result = sorted(result, key=str)

        if _caller == "API":
            return result
        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)
        return callback.ok(result)

    @check_acls(['add:device'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("add device {device_name}")
    def add_device(
        self,
        device_name: Union[str,None]=None,
        device_uuid: Union[str,None]=None,
        auto_remove: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Adds a device to this object. """
        if self.devices is None:
            msg = _("Object does not support devices.")
            raise OTPmeException(msg)

        try:
            remove_time = self.parse_auto_remove(auto_remove)
        except OTPmeException as e:
            return callback.error(str(e))

        if not device_uuid:
            # Device names are unique in the realm, see device.py.
            device = backend.get_object(object_type="device",
                                    realm=config.realm,
                                    name=device_name)
            if not device:
                msg = _("Device does not exist: {device_name}")
                msg = msg.format(device_name=device_name)
                return callback.error(msg)
            device_uuid = device.uuid

        if device_uuid in self.devices:
            if remove_time is not None:
                return self.change_member_auto_remove("devices", device_uuid,
                                                    device_name or device_uuid,
                                                    remove_time,
                                                    force=force,
                                                    callback=callback)
            msg = _("Device already added to {object_type}.")
            msg = msg.format(object_type=self.type)
            return callback.error(msg)

        msg = _("Add device '{device_name}' to {object_type} '{object_name}'?: ")
        msg = msg.format(device_name=device_name or device_uuid,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_device",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # Append device UUID to devices.
        self.devices.append(device_uuid)
        # Update index.
        self.add_index("device", device_uuid)
        if remove_time:
            self.set_auto_remove("devices", device_uuid, remove_time)
        return self._cache(callback=callback)

    @check_acls(['remove:device'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("remove device {device_name}")
    def remove_device(
        self,
        device_name: Union[str,None]=None,
        device_uuid: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Removes a device from this object.

        The device is given by its name, which is unique in the realm
        (see device.py), or by its UUID.
        """
        if self.devices is None:
            msg = _("Object does not support devices.")
            raise OTPmeException(msg)

        # A device that is gone has no name to be found by: it is taken
        # out by its UUID, as remove_host() does it for a host.
        if not device_uuid and device_name and stuff.is_uuid(device_name):
            device_uuid = device_name
        if device_uuid:
            device = backend.get_object(object_type="device",
                                        uuid=device_uuid)
        else:
            device = backend.get_object(object_type="device",
                                    realm=config.realm,
                                    name=device_name)
        if device:
            device_uuid = device.uuid
            device_label = device.name
        elif device_uuid and device_uuid in self.devices:
            device_label = device_uuid
        else:
            msg = _("Device does not exist: {device_name}")
            msg = msg.format(device_name=device_name or device_uuid)
            return callback.error(msg)

        if device_uuid not in self.devices:
            msg = _("Device not in {object_type}.")
            msg = msg.format(object_type=self.type)
            return callback.error(msg)

        msg = _("Remove device '{device_name}' from {object_type} '{object_name}'?: ")
        msg = msg.format(device_name=device_label,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_device",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # Remove device UUID from object.
        self.devices.remove(device_uuid)
        # Update index.
        self.del_index("device", device_uuid)
        self.clear_auto_remove("devices", device_uuid)
        return self._cache(callback=callback)

    @cli.check_rapi_opts()
    @check_acls(acls=['view:devices'])
    def list_devices(
        self,
        **kwargs,
        ):
        """ Return list with all devices assigned to this object. """
        return self.get_devices(**kwargs)

    def get_devices(
        self,
        return_type: str="name",
        _caller: str="API",
        skip_disabled: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Return list with all devices assigned to this object. """
        if self.devices is None:
            msg = _("Object does not support devices.")
            raise OTPmeException(msg)

        result = []
        if not self.devices:
            return result

        search_attr = {}
        if skip_disabled:
            search_attr['enabled'] = {}
            search_attr['enabled']['value'] = True
        # As in get_hosts(). A name is unique in the realm (see
        # device.py), as that of a host: no site in front of it.
        result = backend.search(object_type="device",
                                attribute="uuid",
                                values=self.devices,
                                attributes=search_attr,
                                return_type=return_type)
        result = sorted(result, key=str)

        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)
        return callback.ok(result)

    @object_lock()
    @audit_log()
    @object_changelog("add node {node_name}")
    def add_node(
        self,
        node_name: str,
        force: bool=False,
        run_policies: bool=True,
        verify_acls: bool=True,
        _caller: str="API",
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Adds a node to objects node list. """
        if self.nodes is None:
            msg = _("Object does not support nodes.")
            raise OTPmeException(msg)

        if verify_acls:
            if not self.verify_acl("add:node"):
                msg = denied_msg(self, "add:node")
                return callback.error(msg, exception=PermissionDenied)

        # The name finds a node of any site (see node.py), and only the
        # nodes of our own site are ours to add.
        node = backend.get_object(object_type="node",
                                    realm=config.realm,
                                    site=config.site,
                                    name=node_name)
        if not node or node.site != config.site:
            msg = _("Unknown node: {node_name}")
            msg = msg.format(node_name=node_name)
            return callback.error(msg)

        if node.uuid in self.nodes:
            exception = AlreadyExists
            msg = _("Node is already assigned to {obj_type} '{obj_name}'.")
            msg = msg.format(obj_type=self.type, obj_name=self.name)
            return callback.error(msg, exception=exception)

        msg = _("Add node '{node_name}' to {object_type} '{object_name}'?: ")
        msg = msg.format(node_name=node.name,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                force=force,
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_node",
                                force=force,
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        msg = _("Adding node {node_name} to {obj_type} {obj_name}.")
        msg = msg.format(node_name=node.name, obj_type=self.type, obj_name=self.name)
        callback.send(msg)
        self.nodes.append(node.uuid)
        # Update index.
        self.add_index('node', node.uuid)
        return self._cache(callback=callback)

    @object_lock()
    @audit_log()
    @object_changelog("remove node {node_name}")
    def remove_node(
        self,
        node_name: str,
        force: bool=False,
        verify_acls: bool=True,
        run_policies: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Removes a node from objects nodes list. """
        if self.nodes is None:
            msg = _("Object does not support nodes.")
            raise OTPmeException(msg)

        if verify_acls:
            if not self.verify_acl("remove:node"):
                msg = denied_msg(self, "remove:node")
                return callback.error(msg, exception=PermissionDenied)

        # See add_node().
        node = backend.get_object(object_type="node",
                                    realm=config.realm,
                                    site=config.site,
                                    name=node_name)
        if not node or node.site != config.site:
            msg = _("Unknown node: {node_name}")
            msg = msg.format(node_name=node_name)
            return callback.error(msg)

        if node.uuid not in self.nodes:
            msg = _("Node is not assigned to {obj_type} '{obj_name}'.")
            msg = msg.format(obj_type=self.type, obj_name=self.name)
            return callback.error(msg)

        msg = _("Remove node '{node_name}' from {object_type} '{object_name}'?: ")
        msg = msg.format(node_name=node.name,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_node",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        # Remove node from object.
        self.nodes.remove(node.uuid)
        # Update index.
        self.del_index('node', node.uuid)
        return self._cache(callback=callback)

    @cli.check_rapi_opts()
    @check_acls(acls=['view:nodes'])
    def list_nodes(
        self,
        **kwargs,
        ):
        return self.get_nodes(**kwargs)

    def get_nodes(
        self,
        return_type: str="name",
        skip_disabled: bool=True,
        include_pools: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Get all nodes assigned to this object. """
        exception = None
        if return_type not in [ 'instance', 'uuid', 'oid', 'name', 'read_oid', 'full_oid' ]:
            exception = _("Unknown return type: {return_type}")
            exception = exception.format(return_type=return_type)
        if _caller != "API" and return_type == "instance":
            exception = _("Unknown return type: {return_type}")
            exception = exception.format(return_type=return_type)
        if exception:
            return callback.error(exception)

        result = []
        search_attr = {}
        if skip_disabled:
            search_attr['enabled'] = {}
            search_attr['enabled']['value'] = True
        if self.nodes:
            result = backend.search(object_type="node",
                                    attribute="uuid",
                                    values=self.nodes,
                                    attributes=search_attr,
                                    return_type="uuid")
        if include_pools and self.pools:
            return_attrs = ['node', 'enabled']
            pools_result = backend.search(object_type="pool",
                                        attribute="uuid",
                                        values=self.pools,
                                        return_attributes=return_attrs)
            for pool_uuid in pools_result:
                pool_enabled = pools_result[pool_uuid]['enabled'][0]
                if skip_disabled:
                    if not pool_enabled:
                        continue
                try:
                    pool_nodes = pools_result[pool_uuid]['node']
                except KeyError:
                    pool_nodes = []
                result += pool_nodes

        # The filter again: a node that comes from a pool was not checked.
        if result:
            result = backend.search(object_type="node",
                                    attribute="uuid",
                                    values=result,
                                    attributes=search_attr,
                                    return_type=return_type)
        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)

        return callback.ok(result)

    def _dynamic_group_object_name(self):
        """ The name the dynamic group prompts show. The name of a token is
        only unique with its user: "login" of joe, not "login". """
        if self.type == "token" and self.rel_path:
            return self.rel_path
        return self.name

    @check_acls(['add:dynamic_group'])
    @object_lock()
    @audit_log()
    @object_changelog("add dynamic group {group_name}")
    def add_dynamic_group(
        self,
        group_name: str,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Adds dynamic group to object. """
        if self.dynamic_groups is None:
            msg = _("Object does not support dynamic groups.")
            raise OTPmeException(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                force=force,
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_dynamic_group",
                                force=force,
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        if group_name in self.dynamic_groups:
            msg = _("Dynamic group is already assigned to {object_type} '{object_name}'.")
            msg = msg.format(object_type=self.type, object_name=self.name)
            return callback.error(msg)

        group = backend.get_object(object_type="group",
                                    name=group_name,
                                    realm=config.realm)
        if group:
            msg = _("Cannot add OTPme group as dynamic group.")
            return callback.error(msg)

        msg = _("Add dynamic group '{group_name}' to {object_type} '{object_name}'?: ")
        msg = msg.format(group_name=group_name,
                        object_type=self.type,
                        object_name=self._dynamic_group_object_name())
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        self.dynamic_groups.append(group_name)

        return self._cache(callback=callback)

    @check_acls(['remove:dynamic_group'])
    @object_lock()
    @audit_log()
    @object_changelog("remove dynamic group {group_name}")
    def remove_dynamic_group(
        self,
        group_name: str,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Removes dynamic group from object. """
        if self.dynamic_groups is None:
            msg = _("Object does not support dynamic groups.")
            raise OTPmeException(msg)

        if group_name not in self.dynamic_groups:
            msg = _("Dynamic group is not assigned to {object_type} '{object_name}'.")
            msg = msg.format(object_type=self.type, object_name=self.name)
            return callback.error(msg)

        msg = _("Remove dynamic group '{group_name}' from {object_type} '{object_name}'?: ")
        msg = msg.format(group_name=group_name,
                        object_type=self.type,
                        object_name=self._dynamic_group_object_name())
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_dynamic_group",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        # Remove dynamic group from object.
        self.dynamic_groups.remove(group_name)

        return self._cache(callback=callback)

    @check_acls(acls=['assign:policy'])
    @object_lock()
    @audit_log()
    @object_changelog("add policy {policy_name}")
    def add_policy(
        self,
        policy_name: str,
        force: bool=False,
        check_permissions: bool=True,
        run_policies: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Add OTPme policy to object. """
        if self.type == "site":
            object_site = self.name
        else:
            object_site = self.site

        result = backend.search(object_type="policy",
                                attribute="name",
                                value=policy_name,
                                realm=self.realm,
                                site=object_site,
                                return_type="instance")
        if not result:
            msg = _("Unknown policy: {policy_name}")
            msg = msg.format(policy_name=policy_name)
            return callback.error(msg)

        policy = result[0]

        if self.type not in policy.object_types:
            msg = _("Policy not valid for object type: {object_type}")
            msg = msg.format(object_type=self.type)
            return callback.error(msg)

        if not policy.verify_object(self, callback=callback):
            return callback.error()

        if not policy.allow_multiple:
            # A disabled one counts too, it could be enabled again.
            policies = self.get_policies(policy_type=policy.policy_type,
                                        include_disabled=True)
            if len(policies) > 0:
                msg = _("Policy of this type already exists: {policy_type}")
                msg = msg.format(policy_type=policy.policy_type)
                return callback.error(msg)

        if check_permissions:
            if not policy.check_permissions(callback=callback):
                msg = _("Policy assignment failed.")
                return callback.error(msg)

        # Get policy options.
        policy_options = policy.activate(self, callback=callback)

        try:
            current_options = self.policy_options[policy.uuid]
        except Exception:
            current_options = None

        if policy_options == current_options:
            if policy.uuid in self.policies:
                msg = _("Policy already enabled for this object.")
                return callback.error(msg)

        msg = _("Add policy '{policy_name}' to {object_type} '{object_name}'?: ")
        msg = msg.format(policy_name=policy_name,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_policy",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        # Add policy to object.
        self.policies.append(policy.uuid)
        if policy_options:
            self.policy_options[policy.uuid] = policy_options

        # Update index.
        self.add_index('policy', policy.uuid)

        return self._cache(callback=callback)

    def update_policy(
        self,
        policy_name: str,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Update OTPme policy of object. """
        # The site of the object, as in add_policy(): the policy this
        # object carries is the one of its own site.
        if self.type == "site":
            object_site = self.name
        else:
            object_site = self.site

        # Get policy.
        result = backend.search(object_type="policy",
                                attribute="name",
                                value=policy_name,
                                realm=self.realm,
                                site=object_site,
                                return_type="instance")
        if not result:
            msg = _("Unknown policy: {policy_name}")
            msg = msg.format(policy_name=policy_name)
            return callback.error(msg)

        policy = result[0]

        if policy.uuid not in self.policies:
            msg = _("Policy not enabled for this object: {object_oid}")
            msg = msg.format(object_oid=self.oid)
            return callback.error(msg)

        # Get policy options.
        policy_options = policy.activate(self, callback=callback)

        # Update policy options of object.
        self.policy_options[policy.uuid] = policy_options

        return self._cache(callback=callback)

    # Detaching a policy takes away whatever it enforces, so it must not be
    # cheaper than attaching one. add_policy() needs assign:policy, and a
    # value-less "assign" is not even grantable (it is not in
    # global_write_acls), so that one can only be given verbatim. "remove"
    # is grantable and covers a lot of unrelated things -- extensions,
    # orphans, tokens, dynamic groups -- so require the value ACL here.
    @check_acls(acls=['remove:policy'], need_exact_acl=True)
    @object_lock()
    @audit_log()
    @object_changelog("remove policy {policy_name}")
    def remove_policy(
        self,
        policy_name: str,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Remove OTPme policy from object. """
        # The site of the object, not the site we are on: add_policy()
        # took the policy from the first, so the second would not find
        # again what it attached.
        if self.type == "site":
            object_site = self.name
        else:
            object_site = self.site

        result = backend.search(object_type="policy",
                                attribute="name",
                                value=policy_name,
                                realm=self.realm,
                                site=object_site,
                                return_type="instance")
        if not result:
            msg = _("Unknown policy: {policy_name}")
            msg = msg.format(policy_name=policy_name)
            return callback.error(msg)

        policy = result[0]

        if policy.uuid not in self.policies:
            msg = _("Policy not enabled for this object.")
            return callback.error(msg)

        # Not where it goes with its object (a move to another site, a
        # template).
        if policy.admin_only and kwargs.get('verify_acls', True):
            if not policy.check_permissions(callback=callback):
                return callback.error()

        msg = _("Remove policy '{policy_name}' from {object_type} '{object_name}'?: ")
        msg = msg.format(policy_name=policy_name,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_policy",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        # Remove policy from object.
        self.policies.remove(policy.uuid)
        if policy.uuid in self.policy_options:
            self.policy_options.pop(policy.uuid)
        # Update index.
        self.del_index('policy', policy.uuid)

        return self._cache(callback=callback)

    @cli.check_rapi_opts()
    @check_acls(acls=['view:policies'])
    def list_policies(
        self,
        return_type: str="uuid",
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        # What is assigned, disabled or not.
        kwargs.setdefault('include_disabled', True)
        # As lists, the joining for the client is done below.
        policies = self.get_policies(return_type=return_type, **kwargs)
        # A name says when its policy is disabled. The other return
        # types are for scripts and stay as they are.
        if return_type == "name" and kwargs['include_disabled']:
            enabled_kwargs = dict(kwargs)
            enabled_kwargs['include_disabled'] = False
            enabled = self.get_policies(return_type="name", **enabled_kwargs)
            result = []
            for x_name in policies:
                if x_name not in enabled:
                    x_name = f"{x_name} (disabled)"
                result.append(x_name)
            policies = result
        if _caller == "RAPI":
            policies = ",".join(policies)
        if _caller == "CLIENT":
            policies = "\n".join(policies)
        return callback.ok(policies)

    def get_policies(
        self,
        policy_type: Union[str,None]=None,
        policy_types: Union[List,None]=None,
        hook: Union[str,None]=None,
        child_object: Union[OTPmeBaseObject,None]=None,
        return_type: str="uuid",
        ignore_hooks: bool=False,
        include_disabled: bool=False,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Get policies enabled for this object.

        A disabled policy is left out: it stays assigned but does nothing.
        <include_disabled> is for who has to see every assignment, e.g. to
        carry it along when the object moves to another site.
        """
        if not backend.is_available():
            raise BackendUnavailable("Backend not available.")

        if policy_types is None:
            policy_types = []
        if policy_type is not None:
            if policy_type not in policy_types:
                policy_types.append(policy_type)

        search_result = []
        if self.policies:
            search_attributes = {}
            if policy_types:
                search_attributes['policy_type'] = {
                                            'values'    : policy_types,
                                            }
            if not include_disabled:
                search_attributes['enabled'] = {'value':True}
            if not search_attributes:
                search_attributes = None
            return_attributes = ['uuid']
            if return_type not in return_attributes:
                return_attributes.append(return_type)
            _return_type = "instance"
            if ignore_hooks:
                _return_type = return_type
            ## Search policies assigned to this object.
            #search_result = backend.search(object_type="policy",
            #                                attribute="uuid",
            #                                value="*",
            #                                attributes=search_attributes,
            #                                join_object_type=self.type,
            #                                join_search_attr="uuid",
            #                                join_search_val=self.uuid,
            #                                join_attribute="policy",
            #                                return_type=_return_type)
            # NOTE: we have to get policies by self.policies because on
            #       token (pre) deploy, token object is not written to backend.
            # Search policies assigned to this object.
            search_result = backend.search(object_type="policy",
                                            attribute="uuid",
                                            values=self.policies,
                                            attributes=search_attributes,
                                            return_type=_return_type)
        result = []
        if ignore_hooks:
            result = search_result
        else:
            for policy in search_result:
                add_policy = False
                check_all = True
                check_type = True
                if "all" not in policy.hooks:
                    check_all = False
                    if self.type not in policy.hooks:
                        if not child_object:
                            continue
                        if child_object.type not in policy.hooks:
                            continue
                if self.type not in policy.hooks:
                    if child_object:
                        if child_object.type not in policy.hooks:
                            check_type = False
                    else:
                        check_type = False
                try:
                    object_hooks = policy.hooks[self.type]
                except Exception:
                    object_hooks = []
                try:
                    child_hooks = policy.hooks[child_object.type]
                except Exception:
                    child_hooks = []
                if hook and check_all and hook in policy.hooks["all"]:
                    add_policy = True
                elif hook and check_type and hook in object_hooks:
                    add_policy = True
                elif hook and check_type and child_object and hook in child_hooks:
                    add_policy = True
                elif not hook:
                    add_policy = True

                if not add_policy:
                    continue

                if return_type == "uuid":
                    if policy.uuid not in result:
                        result.append(policy.uuid)
                elif return_type == "full_oid":
                    if policy.oid.full_oid not in result:
                        result.append(policy.oid.full_oid)
                elif return_type == "name":
                    if policy.name not in result:
                        result.append(policy.name)
                elif return_type == "instance" and _caller == "API":
                    if policy not in result:
                        result.append(policy)
                else:
                    msg = _("Unknown return type: {return_type}")
                    msg = msg.format(return_type=return_type)
                    return callback.stop(msg)

        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)

        return callback.ok(result)

    def run_policies(
        self,
        hook_name: Union[str,None]=None,
        token: Union[OTPmeBaseObject,None]=None,
        child_object: Union[OTPmeBaseObject,None]=None,
        policy_type: Union[str,None]=None,
        ignore_policy_types: Union[List,None]=None,
        force: bool=False,
        verify_acls: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Run policies for the given hook. """
        # We need to get arguments via local() before assigning any other vars.
        if ignore_policy_types is None:
            ignore_policy_types = []
        args = locals()
        success_policy_types = []
        from otpme.lib.policy import processed_objects

        # Handle one_time_policy_run decorator stuff.
        proc_id = multiprocessing.get_id()
        if proc_id in processed_objects:
            arguments = {'args':(), 'kwargs':args}
            kwargs_key = stuff.args_to_hash(arguments,
                                ignore_args=['callback'],
                                ignore_classes=['OTPmeOid', 'OTPmeBaseObject'])
            if kwargs_key in processed_objects[proc_id]:
                return
            processed_objects[proc_id].append(kwargs_key)

        policies = self.get_policies(hook=hook_name,
                                    policy_type=policy_type,
                                    child_object=child_object,
                                    return_type="instance")
        # Without policy we are done.
        if not policies:
            return success_policy_types

        # Merge ignore_policy_types.
        ignore_policy_types += self.ignore_policy_types
        if child_object:
            ignore_policy_types += child_object.ignore_policy_types
        ignore_policy_types = list(set(ignore_policy_types))

        for x in policies:
            if not x.enabled:
                continue
            if x.policy_type in ignore_policy_types:
                continue
            try:
                policy_options = stuff.copy_object(dict(self.policy_options[x.uuid]))
            except KeyError:
                policy_options = {}

            for a in kwargs:
                v = kwargs[a]
                policy_options[a] = v

            try:
                x.handle_hook(hook_object=self,
                            hook_name=hook_name,
                            child_object=child_object,
                            force=force,
                            token=token,
                            verify_acls=verify_acls,
                            callback=callback,
                            _caller=_caller,
                            **policy_options)
            except PolicyException as e:
                msg = _("Policy exception: {policy_name}: {exception}")
                msg = msg.format(policy_name=x.name, exception=e)
                callback.error(msg, raise_exception=False)
                # We pass on the PolicyException() to be handled by our caller.
                # This way the calling method can decide what to do e.g. return
                # via callback.error() without raising an exception.
                raise
            except Exception as e:
                config.raise_exception()
                log_msg = _("Internal server error running policy: {policy_name}", log=True)[1]
                log_msg = log_msg.format(policy_name=x.name)
                logger.critical(log_msg)
                # For real exceptions we should raise the exception now via our
                # callback. This will ensure that the exception is raised each
                # time callback.error() is called. This way we should get a
                # useful stacktrace.
                callback.exception(e)

            if x.policy_type not in success_policy_types:
                success_policy_types.append(x.policy_type)

        return success_policy_types

    @cli.check_rapi_opts()
    @check_acls(acls=['view:sync_users'])
    def list_sync_users(
        self,
        **kwargs,
        ):
        """ Get all users assigned to this object. """
        return self.get_sync_users(**kwargs)

    def get_sync_users(
        self,
        return_type: str="name",
        skip_disabled: bool=False,
        include_roles: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Get all users assigned to this object. """
        exception = None
        if return_type not in [ 'instance', 'uuid', 'oid', 'name', 'read_oid', 'full_oid']:
            exception = _("Unknown return type: {return_type}")
            exception = exception.format(return_type=return_type)
        if _caller != "API" and return_type == "instance":
            exception = _("Unknown return type: {return_type}")
            exception = exception.format(return_type=return_type)
        if exception:
            if _caller != "API":
                return callback.error(exception)
            else:
                raise Exception(exception)

        result = []
        # Users assinged to roles assigned to this object.
        if include_roles and self.roles:
            from otpme.lib.classes.role import get_roles
            # Get roles recursive.
            roles_result = []
            for role_uuid in self.roles:
                # Add child roles.
                roles_result += get_roles(role_uuid,
                                        recursive=True,
                                        return_type="instance")
                # Add roles assigned to this object.
                role = backend.get_object(uuid=role_uuid)
                # Ignore orphan roles
                if not role:
                    continue
                if role in roles_result:
                    continue
                roles_result.append(role)
            # Get all role tokens.
            for role in roles_result:
                x_result = role.get_sync_users(skip_disabled=skip_disabled,
                                                include_roles=False,
                                                return_type=return_type)
                result += x_result

        if self.sync_users:
            # Remove duplicates.
            user_uuids = sorted(list(set(self.sync_users)))
            # Search users (return attribute) via user UUID.
            search_attrs = {}
            if skip_disabled:
                search_attrs['enabled'] = {}
                search_attrs['enabled']['value'] = True
            result += backend.search(object_type="user",
                                    attribute="uuid",
                                    values=user_uuids,
                                    attributes=search_attrs,
                                    return_type=return_type)
        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)

        return callback.ok(result)

    @cli.check_rapi_opts()
    # Who may see the tokens sees their users in the token paths
    # anyway. The ACL asked here before, view:token_users, is in the
    # ACL list of no object type and so could not be granted.
    @check_acls(acls=['view:tokens'])
    def list_token_users(
        self,
        **kwargs,
        ):
        """ Get all users that have a token assigned to this object. """
        return self.get_token_users(**kwargs)

    def get_token_users(
        self,
        return_type: str="name",
        skip_disabled: bool=False,
        include_roles: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Get all users that have a token assigned to this object. """
        exception = None
        if return_type not in [ 'instance', 'uuid', 'oid', 'name', 'read_oid', 'full_oid']:
            exception = _("Unknown return type: {return_type}")
            exception = exception.format(return_type=return_type)
        if _caller != "API" and return_type == "instance":
            exception = _("Unknown return type: {return_type}")
            exception = exception.format(return_type=return_type)
        if exception:
            if _caller != "API":
                return callback.error(exception)
            else:
                raise Exception(exception)
        # Get all assigned tokens.
        token_uuids = self.get_tokens(return_type="uuid",
                                    skip_disabled=skip_disabled,
                                    include_roles=include_roles)
        user_uuids = []
        if token_uuids:
            # Get users UUIDs from tokens.
            search_attrs = {}
            return_attrs = ['owner_uuid']
            if skip_disabled:
                search_attrs['enabled'] = {}
                search_attrs['enabled']['value'] = True
            user_uuids = backend.search(object_type="token",
                                            attribute="uuid",
                                            values=token_uuids,
                                            attributes=search_attrs,
                                            return_attributes=return_attrs)
        result = []
        if user_uuids:
            # Remove duplicates.
            user_uuids = sorted(list(set(user_uuids)))
            # Search users (return attribute) via user UUID.
            search_attrs = {}
            if skip_disabled:
                search_attrs['enabled'] = {}
                search_attrs['enabled']['value'] = True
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
    @check_acls(acls=['find:scopes'])
    def find_scopes(
        self,
        **kwargs,
        ):
        """ Get all scopes this object is assigned to.

        A scope holds the objects it is for, so this is the other
        direction: where is this object used.
        """
        return self.get_scopes(**kwargs)

    def get_scopes(
        self,
        return_type: str="name",
        skip_disabled: bool=True,
        include_roles: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Get all scopes this object is assigned to. """
        return_attributes = ['name', 'site', 'enabled']
        if return_type not in return_attributes:
            return_attributes.append(return_type)
        scopes_result = backend.search(object_type="scope",
                                    attribute=self.type,
                                    value=self.uuid,
                                    return_attributes=return_attributes)
        role_scopes_result = {}
        if include_roles:
            roles_result = self.get_roles(return_type="uuid",
                                        skip_disabled=skip_disabled,
                                        recursive=True)
            role_scopes_result = backend.search(object_type="scope",
                                        attribute="role",
                                        values=list(roles_result),
                                        return_attributes=return_attributes)
        result = []
        scope_data = {**scopes_result, **role_scopes_result}
        # Direct ones first, then the ones from the roles. A set() would
        # drop the duplicates too, but also the order.
        all_scopes = list(scopes_result)
        for scope_uuid in role_scopes_result:
            if scope_uuid in all_scopes:
                continue
            all_scopes.append(scope_uuid)
        for scope_uuid in all_scopes:
            scope_name = scope_data[scope_uuid]['name']
            scope_site = scope_data[scope_uuid]['site']
            scope_enabled = scope_data[scope_uuid]['enabled']
            if skip_disabled:
                if not scope_enabled:
                    continue
            if return_type == "name":
                if scope_site != config.site:
                    scope_id = f"{scope_site}/{scope_name}"
                else:
                    scope_id = f"{scope_name}"
            elif return_type == "uuid":
                scope_id = scope_uuid
            else:
                scope_id = scope_data[scope_uuid][return_type][0]
            result.append(scope_id)

        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)

        return callback.ok(result)

    @cli.check_rapi_opts()
    @check_acls(acls=['view:tokens'])
    def list_tokens(
        self,
        **kwargs,
        ):
        """ Get all tokens tokens assigned to this object. """
        return self.get_tokens(**kwargs)

    def get_tokens(
        self,
        return_type: str="rel_path",
        token_types: Union[List,None]=None,
        skip_disabled: bool=True,
        include_roles: bool=False,
        user_uuid: Union[str,None]=None,
        include_options: bool=False,
        include_login_interfaces: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Get all tokens tokens assigned to this object. """
        exception = None
        if return_type not in [ 'instance', 'uuid', 'oid', 'rel_path', 'read_oid', 'full_oid' ]:
            exception = _("Unknown return type: {return_type}")
            exception = exception.format(return_type=return_type)
        if _caller != "API" and return_type == "instance":
            exception = _("Unknown return type: {return_type}")
            exception = exception.format(return_type=return_type)
        if exception:
            return callback.error(exception)
        result = []
        if include_options or include_login_interfaces:
            result = {}
        # Tokens assigned to this object.
        if self.tokens:
            # Search attributes.
            search_attr = {}
            if user_uuid:
                search_attr['owner_uuid'] =  {'value':user_uuid}
            if token_types:
                search_attr['token_type'] =  {'values':token_types}
            if skip_disabled:
                search_attr['enabled'] = {}
                search_attr['enabled']['value'] = True
            _return_type = return_type
            if include_options or include_login_interfaces:
                _return_type = "uuid"
            x_result = backend.search(attribute="uuid",
                                    values=self.tokens,
                                    attributes=search_attr,
                                    object_type="token",
                                    return_type=_return_type)
            if include_options or include_login_interfaces:
                for token_uuid in x_result:
                    result[token_uuid] = {}
                    if include_options:
                        try:
                            token_options = self.token_options[token_uuid]
                        except Exception:
                            token_options = {}
                        result[token_uuid]['token_options'] = token_options
                    if include_login_interfaces:
                        try:
                            login_interfaces = self.token_login_interfaces[token_uuid]
                        except Exception:
                            login_interfaces = {}
                        result[token_uuid]['login_interfaces'] = login_interfaces
            else:
                result += x_result
        # Tokens assinged to roles assigned to this object.
        if include_roles and self.roles:
            from otpme.lib.classes.role import get_roles
            # Get roles recursive.
            roles_result = []
            for role_uuid in self.roles:
                role = backend.get_object(uuid=role_uuid)
                # A disabled role grants nothing, neither to its own
                # tokens nor to those of the roles in it. So before its
                # child roles.
                if skip_disabled and role and not role.enabled:
                    continue
                # Add child roles.
                roles_result += get_roles(role_uuid,
                                        recursive=True,
                                        skip_disabled=skip_disabled,
                                        return_type="instance")
                # Add roles assigned to this object.
                # Ignore orphan roles
                if not role:
                    continue
                if role in roles_result:
                    continue
                roles_result.append(role)
            # Get all role tokens.
            for role in roles_result:
                x_result = role.get_tokens(token_types=token_types,
                                        user_uuid=user_uuid,
                                        skip_disabled=skip_disabled,
                                        include_roles=False,
                                        include_options=include_options,
                                        include_login_interfaces=include_login_interfaces,
                                        return_type=return_type)
                if include_options or include_login_interfaces:
                    for token_uuid in x_result:
                        result[token_uuid] = x_result[token_uuid]
                else:
                    result += x_result

        # Remove duplicates.
        if isinstance(result, list):
            result = sorted(list(set(result)))

        if include_options or include_login_interfaces:
            return result

        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)

        return callback.ok(result)

    @cli.check_rapi_opts()
    def find_objects(
        self,
        object_type: str,
        return_type: str="name",
        skip_disabled: bool=False,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Find objects of the given type that hold a reference to us.

        The other direction of the list_* commands: those answer what is
        assigned to this object, this one answers where this object is
        assigned. Whoever holds a reference indexes it under the type
        name of the object it holds, so what we search for is our own
        type.
        """
        # The ACL cannot sit in a decorator, the object type arrives as
        # an argument. Not for passwords: which of them may be seen is
        # said by each password, the way "otpme-pass list" goes by them,
        # and not by the object they belong to.
        verify_acls = None
        if object_type == "pass":
            if config.auth_token and not config.auth_token.is_admin():
                verify_acls = ["view_public", "view", "view:entries"]
        else:
            find_acl = f"find:{object_type}s"
            if not self.verify_acl(find_acl):
                msg = denied_msg(self, find_acl)
                return callback.error(msg, exception=PermissionDenied)

        search_attributes = {
                        self.type   : {'value':self.uuid},
                        }
        if skip_disabled:
            search_attributes['enabled'] = {'value':True}
        return_attributes = ['uuid', 'site', return_type]
        search_result = backend.search(object_type=object_type,
                                    attributes=search_attributes,
                                    return_attributes=return_attributes,
                                    verify_acls=verify_acls)
        result = []
        for uuid in search_result:
            if return_type == "name":
                x_result = search_result[uuid]['name']
                x_site = search_result[uuid]['site']
                if x_site != config.site:
                    x_result = f"{x_site}/{x_result}"
            else:
                x_result = search_result[uuid][return_type]
            if x_result in result:
                continue
            result.append(x_result)

        result.sort()

        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)
        return callback.ok(result)

    def show_password(
        self,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Show the passwords that belong to this object (otpme-pass). """
        from otpme.lib.classes.otpme_password import show_passwords_of
        return show_passwords_of(self, callback=callback)

    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("sign password_store_members")
    def sign_password_members(
        self,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Sign password_store_members of this unit or site. """
        from otpme.lib.classes.otpme_password import sign_members_of
        return sign_members_of(self, force=force, callback=callback)

    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("unsign password_store_members")
    def unsign_password_members(
        self,
        signer: Union[str,None]=None,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Remove a signature of password_store_members. """
        from otpme.lib.classes.otpme_password import unsign_members_of
        return unsign_members_of(self, signer=signer,
                                force=force, callback=callback)

    def show_password_members(
        self,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Show password_store_members and their signatures. """
        from otpme.lib.classes.otpme_password import show_members_of
        return show_members_of(self, callback=callback)

    @cli.check_rapi_opts()
    @check_acls(acls=['view:roles'])
    def list_roles(
        self,
        **kwargs,
        ):
        """ Return list with all roles assigned to this object. """
        return self.get_roles(**kwargs)

    def get_roles(
        self,
        return_type: str="name",
        _caller: str="API",
        skip_disabled: bool=True,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Return list with all roles assigned to this object.

        The default used to be read_oid, and the command maps of six
        object types did not override it, so their list_roles printed
        OIDs where every other list prints names. No caller relies on
        the default, they all name the return type they want.
        """
        result = []
        if self.roles:
            search_attr = {}
            if skip_disabled:
                search_attr['enabled'] = {}
                search_attr['enabled']['value'] = True
            return_attributes = ['site', return_type]
            search_result = backend.search(object_type="role",
                                        attribute="uuid",
                                        values=self.roles,
                                        attributes=search_attr,
                                        return_attributes=return_attributes)
            for uuid in search_result:
                try:
                    x_result = search_result[uuid][return_type]
                except Exception:
                    continue
                if return_type == "name":
                    x_site = search_result[uuid]['site']
                    if x_site != config.site:
                        x_result = f"{x_site}/{x_result}"
                result.append(x_result)

            result.sort()

        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)
        return callback.ok(result)

    def is_assigned_token(
        self,
        token_uuid: str,
        checked_roles: Union[list,None]=None,
        ):
        """ Whether the token is assigned to this object or one of its roles.

        This and the other is_assigned_*() methods are not cached. Their
        answer decides who gets in, and a cached answer outlived the
        assignment: a worker of authd believes its instances for
        config.cache_update_interval (30 s) without asking for the
        checksum. When the object was written in that time, the caches
        were cleared, and the worker then put the answer of its old
        object back into the cache that all processes share. It came
        after the clear, so every process took it for new and kept it
        until any other object was written. A token taken out of an
        access group or a role logged in for minutes (measured on
        2026-12-02, more than 4 minutes). A key with the checksum of
        the object only helped where the answer came from the object
        itself, not where it came from a role or a parent group.

        Without the cache, a login was not slower: login_benchmark
        with 16 processes and access through a role, 17.8 logins/s
        with the cache and 17.8 without, and 14 ms of authd CPU per
        LDAP bind both ways. The methods walk lists, and the objects
        they load are in the instance cache of the process.
        """
        if checked_roles is None:
            checked_roles = []
        if token_uuid in self.tokens:
            return self.uuid
        for x_uuid in self.roles:
            if (x_uuid, token_uuid) in checked_roles:
                break
            role = backend.get_object(object_type="role", uuid=x_uuid)
            if not role:
                continue
            if not role.enabled:
                continue
            if role.is_assigned_token(token_uuid, checked_roles=checked_roles):
                return role.uuid
            checked_roles.append((x_uuid, token_uuid))
        return False

    def is_assigned_host(
        self,
        host_uuid: str,
        checked_roles: Union[list,None]=None,
        ):
        """ Not cached, see is_assigned_token(). """
        if checked_roles is None:
            checked_roles = []
        if host_uuid in self.hosts:
            return self.uuid
        for x_uuid in self.roles:
            if (x_uuid, host_uuid) in checked_roles:
                break
            role = backend.get_object(object_type="role", uuid=x_uuid)
            if not role:
                continue
            if not role.enabled:
                continue
            if role.is_assigned_host(host_uuid, checked_roles=checked_roles):
                return role.uuid
            checked_roles.append((x_uuid, host_uuid))
        return False

    def is_assigned_device(
        self,
        device_uuid: str,
        checked_roles: Union[list,None]=None,
        ):
        """ Not cached, see is_assigned_token(). """
        if checked_roles is None:
            checked_roles = []
        if device_uuid in self.devices:
            return self.uuid
        for x_uuid in self.roles:
            if (x_uuid, device_uuid) in checked_roles:
                break
            role = backend.get_object(object_type="role", uuid=x_uuid)
            if not role:
                continue
            if not role.enabled:
                continue
            if role.is_assigned_device(device_uuid, checked_roles=checked_roles):
                return role.uuid
            checked_roles.append((x_uuid, device_uuid))
        return False

    def is_assigned_role(
        self,
        role_uuid: str,
        checked_roles: Union[list,None]=None,
        ):
        """ Not cached, see is_assigned_token(). """
        if checked_roles is None:
            checked_roles = []
        if role_uuid in self.roles:
            return self.uuid
        for x_uuid in self.roles:
            if (x_uuid, role_uuid) in checked_roles:
                break
            role = backend.get_object(object_type="role", uuid=x_uuid)
            if not role:
                continue
            if not role.enabled:
                continue
            if role.is_assigned_role(role_uuid):
                return role.uuid
            checked_roles.append((x_uuid, role_uuid))
        return False

    @cli.check_rapi_opts()
    @check_acls(acls=['view:dynamic_groups'])
    def list_dynamic_groups(
        self,
        **kwargs,
        ):
        return self.get_dynamic_groups(**kwargs)

    def _get_dynamic_group_roles(self):
        """ Roles whose dynamic groups apply to this object.

        get_roles() does not mean the same thing for every object type,
        so the direction belongs to the type, not to a parameter the
        caller sets.
        """
        return self.get_roles(recursive=True, return_type="instance")

    def get_dynamic_groups(
        self,
        include_roles: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Return list with all dynamic groups assigned to this object. """
        if self.dynamic_groups is None:
            msg = "This object supports no dynamic groups."
            raise OTPmeException(msg)

        result = []
        if self.dynamic_groups:
            result += self.dynamic_groups

        if include_roles:
            roles = self._get_dynamic_group_roles()
            for role in roles:
                if not role.dynamic_groups:
                    continue
                result += role.dynamic_groups

        # sorted() before set() threw the order away again.
        result = sorted(set(result))

        if _caller == "RAPI":
            result = ",".join(result)
        if _caller == "CLIENT":
            result = "\n".join(result)
        return callback.ok(result)

    def get_attribute(
        self,
        attribute: str,
        verbose_level: int=0,
        verify_acls: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Get object attribute. """
        # Handle base attributes.
        base_attributes = {
                        "uuid"              : self.uuid,
                        "path"              : self.path,
                        "oid"               : self.oid.full_oid,
                        "rel_path"          : self.rel_path,
                        "read_oid"          : self.oid.read_oid,
                        "full_oid"          : self.oid.full_oid,
                        "checksum"          : self.checksum,
                        "sync_checksum"     : self.sync_checksum,
                        }

        if attribute in base_attributes:
            value = base_attributes[attribute]
            if value:
                val_list = [value]
            else:
                val_list = []
            return val_list
        # Handle LDIF attributes.
        if verify_acls:
            if not self.verify_acl("view:attribute:" + attribute):
                msg = denied_msg(self, "view:attribute:" + attribute)
                return callback.error(msg, exception=PermissionDenied)
        try:
            val_list = list(self.ldif[attribute])
        except Exception:
            val_list = []
        return val_list

    @object_lock()
    @audit_log()
    @object_changelog("add attribute {attribute} {value}")
    def add_attribute(
        self,
        attribute: str,
        value: Union[str,int,float,None]=None,
        force: bool=False,
        run_policies: bool=True,
        ignore_ro: bool=False,
        position: int=-1,
        ignore_missing_attributes: Union[List,None]=None,
        verify_acls: bool=True,
        verify_id_range: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Add attribute to object. """
        # Per attribute, like the read side (view:attribute:<name>). A
        # blanket add:attribute still covers all of them, but this way an
        # admin can hand out mail or telephoneNumber without handing out
        # uidNumber with it.
        if verify_acls:
            if not self.verify_acl(f"add:attribute:{attribute}"):
                msg = denied_msg(self, f"add:attribute:{attribute}")
                return callback.error(msg, exception=PermissionDenied)
        if ignore_missing_attributes is None:
            ignore_missing_attributes = []

        msg = _("Add attribute '{attribute}' to {object_type} '{object_name}'?: ")
        msg = msg.format(attribute=attribute,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_attribute",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        # Search extension to add attribute.
        extension = None
        for x in self._extensions:
            e = self._extensions[x]
            if self.type not in e.object_types:
                continue
            ext_attrs = config.get_ldif_attributes(e.name, self.type)
            if attribute not in ext_attrs:
                continue
            if verbose_level > 0:
                msg = _("Using extension '{e_name}' to add attribute '{attribute}' to object.")
                msg = msg.format(e_name=e.name, attribute=attribute)
                callback.send(msg)
            extension = e

        if not extension:
            msg = _("Unable to find extension to add attribute to object: {attribute}")
            msg = msg.format(attribute=attribute)
            return callback.error(msg)

        # Try to add attribute.
        try:
            result = extension.add_attribute(self, attribute, value,
                                position=position,
                                ignore_ro=ignore_ro,
                                verify_id_range=verify_id_range,
                                ignore_missing_attributes=ignore_missing_attributes,
                                verbose_level=verbose_level,
                                callback=callback)
        except Exception as e:
            #config.raise_exception()
            msg = str(e)
            return callback.error(msg)
        # A refusal (read-only, no value) comes as callback.error(),
        # which has told the user already.
        if not result:
            return callback.error()

        # Update extensions.
        self.update_extensions("add_attribute",
                            attribute=attribute,
                            value=value,
                            verbose_level=verbose_level,
                            callback=callback)

        return self._cache(callback=callback)

    @object_lock()
    @audit_log()
    @object_changelog("modify attribute {attribute} from {old_value} to {new_value}")
    def modify_attribute(
        self,
        attribute: str,
        old_value: Union[str,int,float],
        new_value: Union[str,int,float],
        force: bool=False,
        run_policies: bool=True,
        ignore_ro: bool=False,
        verify_acls: bool=True,
        verify_id_range: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Add attribute to object. """
        if verify_acls:
            if not self.verify_acl(f"edit:attribute:{attribute}"):
                msg = denied_msg(self, f"edit:attribute:{attribute}")
                return callback.error(msg, exception=PermissionDenied)

        msg = _("Modify attribute '{attribute}' of {object_type} '{object_name}'?: ")
        msg = msg.format(attribute=attribute,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("modify_attribute",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        # Search extension to add attribute.
        extension = None
        for x in self._extensions:
            e = self._extensions[x]
            if self.type not in e.object_types:
                continue
            ext_attrs = config.get_ldif_attributes(e.name, self.type)
            if attribute not in ext_attrs:
                continue
            if verbose_level > 0:
                msg = _("Using extension '{e_name}' to modify attribute '{attribute}' of object.")
                msg = msg.format(e_name=e.name, attribute=attribute)
                callback.send(msg)
            extension = e

        if not extension:
            msg = _("Unable to find extension to modify attribute of object: {attribute}")
            msg = msg.format(attribute=attribute)
            # FIXME: log user messages?
            #logger.critical(msg)
            return callback.error(msg)

        # Try to add attribute.
        try:
            result = extension.modify_attribute(self, attribute, old_value,
                                        new_value, ignore_ro=ignore_ro,
                                        verify_id_range=verify_id_range,
                                        verbose_level=verbose_level,
                                        callback=callback)
        except Exception as e:
            #config.raise_exception()
            msg = _("Unable to add attribute: {attribute}: {exception}")
            msg = msg.format(attribute=attribute, exception=e)
            return callback.error(msg)
        # A refusal (read-only, an old value we do not have) comes as
        # callback.error(), which has told the user already.
        if not result:
            return callback.error()

        # Update extensions.
        self.update_extensions("modify_attribute",
                            attribute=attribute,
                            old_value=old_value,
                            new_value=new_value,
                            verbose_level=verbose_level,
                            callback=callback)

        return self._cache(callback=callback)

    @object_lock()
    @audit_log()
    @object_changelog("remove attribute {attribute} {value}")
    def del_attribute(
        self,
        attribute: str,
        value: Union[str,int,float,None]=None,
        force: bool=False,
        run_policies: bool=True,
        ignore_ro: bool=False,
        ignore_missing: bool=False,
        verify_acls: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Delete attribute from object. """
        if verify_acls:
            if not self.verify_acl(f"delete:attribute:{attribute}"):
                msg = denied_msg(self, f"delete:attribute:{attribute}")
                return callback.error(msg, exception=PermissionDenied)

        msg = _("Delete attribute '{attribute}' from {object_type} '{object_name}'?: ")
        msg = msg.format(attribute=attribute,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("del_attribute",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        extension = None
        for x in self._extensions:
            e = self._extensions[x]
            if self.type in e.object_types:
                ext_attrs = config.get_ldif_attributes(e.name, self.type)
                if attribute not in ext_attrs:
                    continue
                if verbose_level > 0:
                    msg = _("Using extension '{e_name}' to delete attribute '{attribute}' from object.")
                    msg = msg.format(e_name=e.name, attribute=attribute)
                    callback.send(msg)
                extension = e
                break

        if not extension:
            msg = _("Unable to find extension to delete attribute from object.")
            # FIXME: log user messages?
            #logger.critical(msg)
            return callback.error(msg)

        try:
            result = extension.del_attribute(self, attribute, value,
                                    ignore_ro=ignore_ro,
                                    ignore_missing=ignore_missing,
                                    verbose_level=verbose_level,
                                    callback=callback)
        except MandatoryAttribute as e:
            msg = _("Unable to delete mandatory attribute: {exception}")
            msg = msg.format(exception=e)
            return callback.error(msg, exception=MandatoryAttribute)
        except Exception as e:
            msg = _("Unable to delete attribute: {attribute}: {exception}")
            msg = msg.format(attribute=attribute, exception=e)
            return callback.error(msg)

        if not result:
            return callback.error()

        return self._cache(callback=callback)

    def keeps_dn_class(self, object_class: str):
        """ Whether the object keeps a class for its DN attribute
        without object_class. """
        try:
            dn_attribute = config.dn_attributes[self.type]
        except KeyError:
            return True
        for oc in self.object_classes:
            if oc == object_class:
                continue
            try:
                oc_attributes = config.ldap_object_classes[oc].must \
                                + config.ldap_object_classes[oc].may
            except KeyError:
                continue
            if dn_attribute in oc_attributes:
                return True
        try:
            oc_attributes = config.ldap_object_classes[object_class].must \
                            + config.ldap_object_classes[object_class].may
        except KeyError:
            return True
        # Not the class of the DN attribute.
        if dn_attribute not in oc_attributes:
            return True
        return False

    def list_valid_object_classes(
        self,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ List all valid object classes of object """
        valid_object_classes = []
        for x in self._extensions:
            e = self._extensions[x]
            valid_object_classes += e.get_valid_object_classes(self)
        valid_object_classes.sort()
        return callback.ok("\n".join(valid_object_classes))

    def list_valid_attributes(
        self,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ List all valid attributes of object """
        valid_attributes = []
        for x in self._extensions:
            e = self._extensions[x]
            valid_attributes += e.get_valid_attributes(self.type)
        valid_attributes.sort()
        return callback.ok("\n".join(valid_attributes))

    @check_acls(acls=['add:object_class'])
    @object_lock()
    @audit_log()
    @object_changelog("add object class {object_class}")
    def add_object_class(
        self,
        object_class: str,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Add object_class to object """
        msg = _("Add object class '{object_class}' to {object_type} '{object_name}'?: ")
        msg = msg.format(object_class=object_class,
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_object_class",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        extension = None
        for e in self._extensions:
            extension = self._extensions[e]
            if self.type in extension.object_types:
                if object_class in extension.object_classes[self.type]:
                    if verbose_level > 0:
                        msg = _("Using extension '{extension_name}' to add object class '{object_class}' to object.")
                        msg = msg.format(extension_name=extension.name,
                                        object_class=object_class)
                        callback.send(msg)
                    break
            extension = None

        if not extension:
            msg = _("Unable to find extension to add object class to object: {object_class}")
            msg = msg.format(object_class=object_class)
            # FIXME: log user messages?
            #logger.critical(msg)
            return callback.error(msg)

        try:
            result = extension.add_object_class(self, object_class,
                                    verbose_level=verbose_level,
                                    callback=callback)
        except Exception as e:
            msg = _("Error adding object class: {exception}")
            msg = msg.format(exception=e)
            return callback.error(msg)
        # A refusal (already assigned) comes as callback.error(), which
        # has told the user already.
        if not result:
            return callback.error()

        return self._cache(callback=callback)

    @check_acls(acls=['delete:object_class'])
    @object_lock()
    @audit_log()
    @object_changelog("remove object class {object_class}")
    def del_object_class(
        self,
        object_class: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Delete object class from object """
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("del_object_class",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        # xxxxxxxxxxx
        # FIXME: how to handle ACLs here?
        if object_class not in self.object_classes:
            object_type = f"{self.type[0].upper()}{self.type[1:]}"
            msg = _("{object_type} does not have object class '{object_class}' assigned.")
            msg = msg.format(object_type=object_type, object_class=object_class)
            return callback.error(msg)
        # The entry is named by its DN attribute (ou of a unit, uid of a
        # user), and one of its classes has to allow it. Without such a
        # class ldapd serves an entry its own name does not fit.
        if not self.keeps_dn_class(object_class):
            msg = _("Object class '{object_class}' carries the DN attribute '{dn_attribute}' and cannot be removed.")
            msg = msg.format(object_class=object_class,
                            dn_attribute=config.dn_attributes[self.type])
            return callback.error(msg)
        if self.confirmation_policy == "force":
            force = True

        extension = None
        for e in self._extensions:
            extension = self._extensions[e]
            if self.type in extension.object_types:
                if object_class in extension.object_classes[self.type]:
                    break
            extension = None
        if not extension:
            msg = _("Failed to get extension to handle object class: {object_class}")
            msg = msg.format(object_class=object_class)
            return callback.error(msg)

        while True:
            extension.clear_object_class(self,
                                        object_class,
                                        force=force,
                                        callback=callback)
            if force:
                break
            msg = _("Delete object class '{object_class}'?: ")
            msg = msg.format(object_class=object_class)
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()
            force = True

        self.object_classes.remove(object_class)

        return self._cache(callback=callback)

    def _invalidate_ldif_caches(self):
        """ The LDIF of this object changed in memory.

        Our own caches go. The other processes are told when it is
        stored, see cache.add_modified_object(), and for the LDIF that
        is outdate_object(), which asks for a tree object. An offline
        object or one of another type is told about here, as nobody
        does it later.
        """
        notify = bool(self.offline) \
                or self.type not in config.tree_object_types
        ldif_cache.invalidate(shared=notify)
        ldap_search_cache.invalidate(shared=notify)

    def add_ldif(self, ldif: List, position=-1):
        """ Add LDIF to object. """
        for x in ldif:
            a = x[0]
            v = x[1]
            if v is None:
                msg = _("Cannot add empty attribute: {attribute}")
                msg = msg.format(attribute=a)
                raise Exception(msg)
            if a not in self.ldif:
                self.ldif[a] = []
            if v not in self.ldif[a]:
                if position == -1:
                    self.ldif[a].append(v)
                else:
                    self.ldif[a].insert(position, v)
                # Update index. modifyTimestamp as well: an LDAP filter
                # on it is answered from the index.
                ldif_attr = f"ldif:{a}"
                self.add_index(ldif_attr, v)
            if a == "dn":
                self.ldif.move_to_end(key=a, last=False)

        self.add_ldif_attributes(ldif)

        try:
            self.ldif.move_to_end("modifyTimestamp")
        except KeyError:
            pass

        now = time.time_ns()
        self.ldif_journal.append([now, "add", ldif, position])

        # Invalidate LDIF cache.
        self._invalidate_ldif_caches()

    def del_ldif(self, ldif: List):
        """ Del LDIF from object. """
        for x in ldif:
            a = x[0]
            v = x[1]
            try:
                attr_values = self.ldif[a]
            except Exception:
                attr_values = []
            try:
                attr_values.remove(v)
            except Exception:
                pass
            if len(attr_values) == 0:
                try:
                    self.ldif.pop(a)
                except KeyError:
                    pass
            # Update index.
            now = time.time_ns()
            if a == "modifyTimestamp":
                self.ldif_journal.append([now, "del", [[a]]])
            else:
                self.ldif_journal.append([now, "del", [[a, v]]])
            ldif_attr = f"ldif:{a}"
            self.del_index(ldif_attr, v)

        self.del_ldif_attributes(ldif)

        self._invalidate_ldif_caches()

    def add_ldif_attributes(self, ldif: List):
        """ Add LDIF attributes to object. """
        for x in ldif:
            a = x[0]
            if a in self.ldif_attributes:
                continue
            self.ldif_attributes.append(a)
        self._invalidate_ldif_caches()

    def del_ldif_attributes(self, ldif: List):
        """ Remove LDIF attributes from object, the ones without a value.

        del_ldif() removes one value, and an attribute with more than
        one (objectClass, mail) keeps the others. It was taken off this
        list all the same, and verify() reads its mandatory attributes
        from here: an attribute that was there was reported missing. """
        for x in ldif:
            a = x[0]
            if a not in self.ldif_attributes:
                continue
            if a in self.ldif:
                continue
            self.ldif_attributes.remove(a)
        self._invalidate_ldif_caches()

    def get_ldif(
        self,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Return objects LDIF. """
        ldif = self._get_ldif(_caller=_caller, **kwargs)
        return callback.ok(ldif, return_value=True)

    def _get_ldif(
        self,
        attributes: Union[str,list,None]=None,
        _caller: str="API",
        **kwargs,
        ):
        """ The LDIF of the object as LDAP shows it to who asks.

        Not cached: who asks is no part of the key of ldif_cache, and
        that decides what is in it.
        """
        text = False
        if _caller == "CLIENT":
            text = True
        requested = None
        if attributes:
            if isinstance(attributes, str):
                attributes = attributes.split(",")
            # LDAP attribute names are case insensitive.
            requested = {x.strip().lower() for x in attributes}
            # There is no objectClass without the DN, see get_ldif().
            if "objectclass" in requested:
                requested.add("dn")
        truncate_jpeg_photo = True
        if requested and "jpegphoto" in requested:
            truncate_jpeg_photo = False
        object_ldif = self.ldif.copy()
        # The photo of a user is an object of its own, not part of the
        # LDIF (see data_objects/photo.py). Shown here all the same --
        # truncated unless asked for -- so it is visible that one is set.
        if self.type == "user":
            from otpme.lib.classes.data_objects.photo import read_photo
            photo = read_photo(self.uuid)
            if photo:
                object_ldif['jpegPhoto'] = [photo]
        wanted = list(object_ldif)
        if requested is not None:
            wanted = [x for x in wanted if x.lower() in requested]
        else:
            on_request = get_on_request_attributes(auth_token=config.auth_token)
            wanted = [x for x in wanted if x.lower() not in on_request]
        visible = LDIFViewer().get_visible(wanted, self.type, self.acls)
        return get_ldif(ldif=object_ldif, text=text,
                        attributes=visible,
                        truncate_jpeg_photo=truncate_jpeg_photo)

    def get_object_classes(
        self,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Return objects LDIF object classes """
        if _caller == "CLIENT":
            ocs = "\n".join(self.object_classes)
        else:
            ocs = list(self.object_classes)
        return callback.ok(ocs)

    @check_acls(acls=['enable:object'])
    @check_special_user()
    @object_lock()
    @audit_log()
    @object_changelog("enable")
    def enable(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable the object. """
        if self._enabled:
            object_type = f"{self.type[0].upper()}{self.type[1:]}"
            msg = _("{object_type} already enabled.")
            msg = msg.format(object_type=object_type)
            return callback.error(msg)

        msg = _("Enable {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable",
                                callback=callback,
                                _caller=_caller,
                                force=force)
            except Exception as e:
                log_msg = str(e)
                logger.warning(log_msg)
                return callback.error()

        self._enabled = True
        # This instance may have seen its time run out.
        self._auto_disable_pending = False
        # Update index.
        self.update_index('enabled', True)

        if self.auto_disable:
            self.auto_disable_start_time = time.time()
            msg = _("Auto-disable active for this object: {auto_disable_time}")
            msg = msg.format(auto_disable_time=self.auto_disable_time)
            callback.send(msg)
            # Clear hostd dict.
            try:
                multiprocessing.auto_disable_times.pop(self.uuid)
            except KeyError:
                pass

        return self._cache(callback=callback)

    @check_acls(acls=['disable:object'])
    @object_lock()
    @audit_log()
    @object_changelog("disable")
    def disable(
        self,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Disable the object. """
        if not force:
            if config.auth_token:
                if config.auth_token.owner_uuid == self.uuid:
                    return callback.error("You cannot disable yourself. :)")
                if config.auth_token.uuid == self.uuid and not force:
                    return callback.error("Cannot disable token used at login.")
                if config.auth_token.destination_token:
                    dst_token = config.auth_token.dst_token
                    if dst_token and dst_token.uuid == self.uuid and not force:
                        return callback.error("Cannot disable token used at login.")
            if self.name == config.admin_user_name:
                return callback.error("Cannot disable admin user.")

        if not self._enabled:
            object_type = f"{self.type[0].upper()}{self.type[1:]}"
            msg = _("{object_type} '{object_name}' already disabled.")
            msg = msg.format(object_type=object_type, object_name=self.name)
            return callback.error(msg)

        msg = _("Disable {type} '{name}'?: ")
        msg = msg.format(type=self.type, name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                config.raise_exception()
                return callback.error(msg)

        self._enabled = False
        # Update index.
        self.update_index('enabled', False)

        return self._cache(callback=callback)

    def find_acls(
        self,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Get the ACLs this object holds on other objects.

        Not the ACLs set on this object -- those are list_acls. This
        searches everything else for a grant to us.
        """
        msg = _("You must be admin for this command.")
        if not require_admin(self, "find_acls", msg, callback=callback):
            return False
        acl_search_regex = f"{self.type}:{self.uuid}:*"
        result = backend.search(attribute="acl",
                                value=acl_search_regex,
                                return_raw_acls=True,
                                return_attributes=['uuid', 'read_oid'])
        acls = []
        acls_callback_result = []
        for x_uuid in result['acls']:
            x_oid = result['objects'][x_uuid]['read_oid']
            for raw_acl in result['acls'][x_uuid]:
                _acl = otpme_acl.decode(raw_acl)
                if _acl.owner_uuid != self.uuid:
                    continue
                _acl_id = otpme_acl.resolve_aclgroup_acl(_acl.id)
                _acl_string = f"{x_oid} {_acl_id}"
                if _caller == "CLIENT":
                    # Appended first, then the block checked: the other
                    # way round the entry that fills the block is the
                    # one the send() happens for, and it goes nowhere --
                    # every hundred-and-first ACL was missing from what
                    # the client saw, while the list returned here was
                    # complete.
                    acls_callback_result.append(_acl_string)
                    if len(acls_callback_result) >= ACL_SEND_BLOCK:
                        callback.send("\n".join(acls_callback_result))
                        acls_callback_result = []
                acls.append(_acl_string)
        if acls_callback_result:
            callback.send("\n".join(acls_callback_result))

        if _caller == "CLIENT":
            return callback.ok()

        return callback.ok(acls)

    @object_lock()
    @audit_log()
    @object_changelog("enable acl inheritance")
    def enable_acl_inheritance(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable ACL inheritance for the object """
        if self.acl_inheritance_enabled is None:
            msg = _("Object cannot inherit ACLs.")
            return callback.error(msg)

        if not self.verify_acl("enable:acl_inheritance"):
            msg = denied_msg(self, "enable:acl_inheritance")
            return callback.error(msg, exception=PermissionDenied)

        if self.acl_inheritance_enabled:
            msg = _("ACL inheritance already enabled.")
            return callback.error(msg)

        msg = _("Enable ACL inheritance?: ")
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_acl_inheritance",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        self.acl_inheritance_enabled = True

        self.update_index('acl_inheritance_enabled',
                        self.acl_inheritance_enabled)

        return self._cache(callback=callback)

    @object_lock()
    @audit_log()
    @object_changelog("disable acl inheritance")
    def disable_acl_inheritance(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable ACL inheritance for the object """
        if self.acl_inheritance_enabled is None:
            msg = _("Object cannot inherit ACLs.")
            return callback.error(msg)

        if not self.verify_acl("disable:acl_inheritance"):
            msg = denied_msg(self, "disable:acl_inheritance")
            return callback.error(msg, exception=PermissionDenied)

        if not self.acl_inheritance_enabled:
            msg = _("ACL inheritance already disabled.")
            return callback.error(msg)

        msg = _("Disable ACL inheritance?: ")
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_acl_inheritance",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        self.acl_inheritance_enabled = False

        self.update_index('acl_inheritance_enabled',
                        self.acl_inheritance_enabled)

        return self._cache(callback=callback)

    def verify_acl(
        self,
        acl: str,
        **kwargs,
        ):
        """ Wrapper class that may be overridden by child class """
        return self._verify_acl(acl, **kwargs)

    def _verify_acl(
        self,
        acl: str,
        need_exact_acl: bool=False,
        check_admin_user: bool=True,
        check_admin_role: bool=True,
        auth_token: Union[OTPmeBaseObject,None]=None,
        ):
        """ Check if current user is authorized by the given ACL """
        # Site admins should not have access to realm, site, nodes
        # or admin token without ACL check.
        if self.type == "realm":
            check_admin_role = False
        # The units right below the site are asked on the site. Adding
        # and deleting them is no change to the site itself. A unit the
        # site comes with cannot be deleted, and the members of a unit
        # are asked one by one, so the nodes stay out of reach.
        if self.type == "site":
            if acl not in ["add:unit", "delete:unit"]:
                check_admin_role = False
        if self.type == "node":
            check_admin_role = False
        # Site admins should not add, delete, join or unjoin nodes. The
        # node itself is covered above, but adding and deleting one is
        # asked on the unit it sits in, and joining and leaving on the
        # join access group.
        if self.type == "unit":
            if acl in ["add:node", "delete:node"]:
                check_admin_role = False
        if self.type == "accessgroup":
            if acl in ["join:node", "leave:node"]:
                check_admin_role = False
        if self.uuid == config.admin_token_uuid:
            check_admin_role = False
        # Same for whatever else the site put out of their reach. Only
        # asked while the shortcut is still in play: with it already
        # gone the answer changes nothing, and this reads the site.
        if check_admin_role:
            from otpme.lib.classes.site import get_site_admin_blacklist
            site_admin_blacklist = get_site_admin_blacklist()
            if self.uuid in site_admin_blacklist:
                check_admin_role = False
            # Make sure user tokens are blacklisted too.
            if self.type == "token":
                if self.owner_uuid in site_admin_blacklist:
                    check_admin_role = False

        result = otpme_acl.verify(uuid=self.uuid, acl_list=self.acls, acl=acl,
                                    check_admin_role=check_admin_role,
                                    check_admin_user=check_admin_user,
                                    need_exact_acl=need_exact_acl,
                                    auth_token=auth_token,
                                    object_type=self.type)
        return result

    def get_acl_apply_ids(
        self,
        acl: OTPmeACL,
        inherit: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Get normal and recursive apply IDs. """
        # Default apply IDs.
        apply_id = None
        recursive_apply_id = None

        # Check if ACL is supported.
        supported_acl = self.check_supported_acl(acl=acl)

        if inherit:
            # On inheritance ignore non default ACLs.
            if not acl.default:
                return apply_id, recursive_apply_id
            # Recursive ACLs only apply if they are supported by this object.
            if acl.recursive:
                if supported_acl:
                    recursive_apply_id = acl.id
            # If the ACL object type matches this object we have to apply the
            # default ACL.
            if acl.object_type is None or acl.object_type == self.type:
                apply_id = acl.apply_id
            elif supported_acl:
                # If the ACL is not for this object but a supported default acl
                # add it by acl id.
                apply_id = acl.id
            elif self.type == "user" and acl.object_type == "token":
                # A token inherits from its user, not from the unit, so
                # the user holds the default token ACLs of the unit, as
                # the walk of add_acl -r below hands them over. Without
                # this a new user or one moved into the unit got none
                # of them, and so none of its tokens.
                apply_id = acl.id
                if acl.recursive:
                    apply_id = acl.id[1:]
            # The same for an ACL group given to the whole subtree
            # (++@): the user holds it for its tokens (+@).
            if acl.aclgroup_uuid and acl.recursive and self.type == "user":
                recursive_apply_id = acl.id[1:]
        else:
            if acl.aclgroup_uuid and acl.default and self.type == "user":
                # An ACL group for the whole subtree (++@) the same way
                # as the token ACLs below: the user holds it for its
                # tokens (+@). One for the members of the unit only
                # (+@) is not for its tokens.
                if acl.recursive:
                    apply_id = acl.id[1:]
            elif supported_acl:
                apply_id = acl.id
            else:
                # For users we have to apply default and recursive token ACLs
                # with modified apply ID.
                if self.type == "user" and acl.object_type == "token":
                    if acl.default:
                        apply_id = acl.id
                    # For recursive ACLs we have to remove the first "+"
                    # (e.g. ++token:add) from the apply ID.
                    if acl.recursive:
                        apply_id = acl.id[1:]
                        recursive_apply_id = apply_id

        # Make sure we do not return same apply IDs.
        if recursive_apply_id == apply_id:
            recursive_apply_id = None

        return apply_id, recursive_apply_id

    def check_supported_acl(
        self,
        acl: OTPmeACL,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Check if the given ACL is supported by this object. """
        # An ACL group can be put on any object: it grants what it holds
        # for the type of the object, which may be nothing. Handed down
        # (+@, ++@) only by what has members, and by a user to its
        # tokens (+@), see get_acl_apply_ids().
        if acl.aclgroup_uuid:
            if not acl.default:
                return True
            if self.type == "user":
                return not acl.recursive
            return self.type in ("site", "unit")
        acl_types = ['acls']
        if acl.default:
            if acl.recursive:
                acl_types = ['recursive_default_acls']
            else:
                acl_types = ['default_acls']

        # The cached one: nobody is waiting for an answer here, and
        # this runs once per ACL of every object an ACL walk touches.
        supported_acls = self._get_supported_acls(acl_types=acl_types)
        if acl.id in supported_acls:
            return True

        # A sub value narrows a supported ACL -- edit:attribute:mail grants
        # strictly less than edit:attribute -- so accept it if the ACL
        # without the sub value is supported. Attribute names cannot be
        # registered as supported ACLs, they come from the LDAP schema, so
        # this is the only way to hand out a single one of them.
        if acl._sub_value:
            sub_value_suffix = f":{acl._sub_value}"
            if acl.id.endswith(sub_value_suffix):
                parent_acl_id = acl.id[:-len(sub_value_suffix)]
                if parent_acl_id in supported_acls:
                    return True

        return False

    @supported_acls_cache.cache_method()
    def _get_supported_acls(
        self,
        acl_types: Union[List,None]=None,
        **kwargs,
        ):
        """ The ACLs the object supports, and nothing else.

        This is cached, so it returns them and sends nothing: a cached
        callback.ok() would cache the sending, not the answer.
        """
        if acl_types is None:
            acl_types = ['acls']
        from otpme.lib.extensions import utils
        acls = []

        if "acls" in acl_types:
            for i in self._acls:
                acls.append(i)
            for i in self._value_acls:
                for v in self._value_acls[i]:
                    acls.append(f"{i}:{v}")

        if "default_acls" in acl_types:
            for i in self._default_acls:
                if i.startswith("+"):
                    object_type = i.split("+")[1]
                    # Build module path to module.
                    object_module_path = get_object_module_path(object_type)
                    # Import object module.
                    object_module = importlib.import_module(object_module_path)
                    # Get object ACLs.
                    for a in object_module.get_acls():
                        default_acl = f"+{object_type}:{a}"
                        acls.append(default_acl)

                    # Get subtye ACLs.
                    sub_types = config.get_sub_object_types(object_type)
                    for sub_type in sub_types:
                        object_module_path = f"otpme.lib.{object_type}.{sub_type}.{sub_type}"
                        object_module = importlib.import_module(object_module_path)
                        for a in object_module.get_acls():
                            default_acl = f"+{object_type}:{a}"
                            acls.append(default_acl)
                        value_acls = object_module.get_value_acls()
                        for a in value_acls:
                            for v in value_acls[a]:
                                default_acl = f"+{object_type}:{a}:{v}"
                                acls.append(default_acl)

                    # Get extension ACLs.
                    for a in utils.get_acls(object_type):
                        default_acl = f"+{object_type}:{a}"
                        acls.append(default_acl)

                    # Get object value ACLs.
                    value_acls = object_module.get_value_acls()
                    for a in value_acls:
                        for v in value_acls[a]:
                            default_acl = f"+{object_type}:{a}:{v}"
                            acls.append(default_acl)

                    # Get extension value ACLs.
                    value_acls = utils.get_value_acls(object_type)
                    for a in value_acls:
                        for v in value_acls[a]:
                            default_acl = f"+{object_type}:{a}:{v}"
                            acls.append(default_acl)

                    # Get subtye ACLs.
                    sub_types = config.get_sub_object_types(object_type)
                    for sub_type in sub_types:
                        object_module_path = f"otpme.lib.{object_type}.{sub_type}.{sub_type}"
                        object_module = importlib.import_module(object_module_path)
                        for a in object_module.get_acls():
                            default_acl = f"+{object_type}:{a}"
                            acls.append(default_acl)
                        value_acls = object_module.get_value_acls()
                        for a in value_acls:
                            for v in value_acls[a]:
                                default_acl = f"+{object_type}:{a}:{v}"
                                acls.append(default_acl)

                else:
                    default_acl = f"+{i}"
                    acls.append(default_acl)

        if "recursive_default_acls" in acl_types:
            for i in self._recursive_default_acls:
                if i.startswith("+"):
                    object_type = i.split("+")[1]
                    # Build module path to module.
                    object_module_path = get_object_module_path(object_type)
                    # Import object module.
                    object_module = importlib.import_module(object_module_path)
                    # Get object ACLs.
                    for a in object_module.get_acls():
                        default_acl = f"++{object_type}:{a}"
                        acls.append(default_acl)

                    # Get extension ACLs.
                    for a in utils.get_acls(object_type):
                        default_acl = f"++{object_type}:{a}"
                        acls.append(default_acl)

                    # Get object value ACLs.
                    value_acls = object_module.get_value_acls()
                    for a in value_acls:
                        for v in value_acls[a]:
                            default_acl = f"++{object_type}:{a}:{v}"
                            acls.append(default_acl)

                    # Get extension value ACLs.
                    value_acls = utils.get_value_acls(object_type)
                    for a in value_acls:
                        for v in value_acls[a]:
                            default_acl = f"++{object_type}:{a}:{v}"
                            acls.append(default_acl)

                    # Get subtye ACLs.
                    sub_types = config.get_sub_object_types(object_type)
                    for sub_type in sub_types:
                        object_module_path = f"otpme.lib.{object_type}.{sub_type}.{sub_type}"
                        object_module = importlib.import_module(object_module_path)
                        for a in object_module.get_acls():
                            default_acl = f"++{object_type}:{a}"
                            acls.append(default_acl)
                        value_acls = object_module.get_value_acls()
                        for a in value_acls:
                            for v in value_acls[a]:
                                default_acl = f"++{object_type}:{a}:{v}"
                                acls.append(default_acl)

                else:
                    default_acl = f"++{i}"
                    acls.append(default_acl)

        return acls

    @object_lock()
    def inherit_default_acl(
        self,
        acl: OTPmeACL,
        force: bool=False,
        verify_acls: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Inherit default ACL from parent object. """
        exception = None

        # Skip normal ACLs.
        if not acl.default:
            return callback.ok()

        # Do not inherit ACL if object does not support it.
        if self.acl_inheritance_enabled is None:
            return callback.ok()
        # Do not inherit ACL if its disabled.
        if not force:
            if not self.acl_inheritance_enabled:
                if verbose_level >= 2:
                    msg = _("ACL inheritance disabled for object {object_oid}")
                    msg = msg.format(object_oid=self.oid)
                    callback.send(msg)
                # Disabled ACL inheritance is not an error.
                return callback.ok()

        # Get ACL apply IDs.
        apply_id, recursive_apply_id = self.get_acl_apply_ids(acl=acl,
                                                            inherit=True)

        # Both at once: each of them would otherwise walk the tree of
        # this object on its own.
        apply_ids = [x for x in (recursive_apply_id, apply_id) if x]
        if apply_ids:
            try:
                add_status = self.add_acl(acls=apply_ids,
                                        owner_uuid=acl.owner_uuid,
                                        force=True,
                                        verify_acls=verify_acls,
                                        raise_exception=True,
                                        verbose_level=verbose_level,
                                        callback=callback,
                                        **kwargs)
                if not add_status:
                    exception = "Failed to add ACL: {acl}"
                    exception = exception.format(acl=acl.id)
            except ValueError as e:
                pass
            except Exception as e:
                if not exception:
                    exception = str(e)

        if exception:
            return callback.error(exception)

        return callback.ok()

    @object_lock()
    def disinherit_default_acl(
        self,
        acl: OTPmeACL,
        force: bool=False,
        verify_acls: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Disinherit default ACL from parent object. """
        exception = None
        # Skip normal ACLs.
        if not acl.default:
            return callback.ok()
        # Do not inherit ACL if object does not support it.
        if self.acl_inheritance_enabled is None:
            return callback.ok()
        # Do not disinherit ACL if its disabled.
        if not force:
            if not self.acl_inheritance_enabled:
                if verbose_level >= 2:
                    msg = _("ACL inheritance disabled for object {object_oid}")
                    msg = msg.format(object_oid=self.oid)
                    callback.send(msg)
                # Disabled ACL inheritance is not an error.
                return callback.ok()

        # Get ACL apply IDs.
        apply_id, recursive_apply_id = self.get_acl_apply_ids(acl=acl,
                                                            inherit=True)

        # Both at once, see inherit_default_acl().
        del_acls = []
        for x_apply_id in (recursive_apply_id, apply_id):
            if not x_apply_id:
                continue
            del_acls.append(f"{acl.owner_type}:{acl.owner_uuid}:{x_apply_id}")
        if del_acls:
            try:
                del_status = self.del_acl(acls=del_acls,
                                        force=True,
                                        verify_acls=verify_acls,
                                        verbose_level=verbose_level,
                                        callback=callback,
                                        **kwargs)
                if not del_status:
                    exception = True
            except Exception as e:
                if not exception:
                    exception = str(e)

        if exception:
            return callback.error(exception)

        return callback.ok()

    @object_lock()
    def inherit_acls(
        self,
        parent_object: Union[OTPmeBaseObject,None]=None,
        remove: bool=False,
        force: bool=False,
        verify_acls: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Inherit ACLs from parent object. """
        exception = None

        # Realms do not inherit ACLs.
        if self.type == "realm":
            return True

        if parent_object is None:
            try:
                parent_object = self.get_parent_object()
            except Exception as e:
                msg = _("Unable to get parent object: {object_oid}: {exception}")
                msg = msg.format(object_oid=self.oid, exception=e)
                return callback.error(msg)

        # Inherit parent object ACLs.
        for x in parent_object.acls:
            try:
                acl = otpme_acl.decode(x)
            except Exception as e:
                msg, log_msg = _("Error decoding ACL: {acl}: {exception}", log=True)
                msg = msg.format(acl=acl, exception=e)
                log_msg = log_msg.format(acl=acl, exception=e)
                logger.critical(log_msg)
                return callback.error(msg)

            if remove:
                status = self.disinherit_default_acl(acl=acl,
                                                force=force,
                                                verify_acls=verify_acls,
                                                verbose_level=verbose_level,
                                                callback=callback,
                                                **kwargs)
                if not status:
                    exception = _("Failed to disinherit ACLs.")
            else:
                status = self.inherit_default_acl(acl=acl,
                                                force=force,
                                                verify_acls=verify_acls,
                                                verbose_level=verbose_level,
                                                callback=callback,
                                                **kwargs)
                if not status:
                    exception = _("Failed to inherit ACLs.")

        if exception:
            return callback.error(exception)

        return callback.ok()

    def get_move_acl_inheritance(self, keep_acls=False):
        """ Whether a move hands this object the default ACLs of where it
        goes, and takes those of where it was.

        That is what ACL inheritance says, and the only thing it says:
        add_acl -r and -a are asked for and reach the object whatever
        it says. The parent is the unit, for a token the user.

        Returns (True or False, why not).
        """
        # Do not inherit ACL if object does not support it.
        if self.acl_inheritance_enabled is None:
            return False, _("Object cannot inherit ACLs")

        if self.acl_inheritance_enabled is False:
            return False, _("ACL inheritance disabled")

        if self.type == "user":
            if self.is_admin():
                return False, _("ACL inheritance for admin users not allowed")
        if self.type == "token":
            if self.is_admin():
                return False, _("ACL inheritance for admin tokens not allowed")

        if self.uuid == config.admin_role_uuid:
            return False, _("ACL inheritance for admin role not allowed")

        # Or whoever may move an object would hand it the default ACLs
        # of wherever it goes.
        for acl in ("add:acl", "delete:acl"):
            if not self.verify_acl(acl):
                return False, denied_msg(self, acl)

        # Only ever switches the inheritance off. Letting keep_acls=False
        # switch it on would step over every check above -- including the
        # one for add:acl/delete:acl on this object, which is what keeps
        # somebody who may move an object into a unit from handing
        # themselves the default ACLs of that unit. The CLI never sends
        # False (--keep-acls maps to True), but the command takes the
        # argument, so the API can.
        if keep_acls:
            return False, ""

        return True, ""

    @check_acls(acls=['view:acl'])
    @audit_log()
    def list_acls(
        self,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Get the ACLs set on this object.

        The other direction is find_acls: the ACLs this object holds on
        other objects.
        """
        if run_policies:
            try:
                self.run_policies("get_acls",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        acls = [format_acl(x) for x in self.acls]
        acls.sort()

        if _caller == "CLIENT":
            acls = "\n".join(acls)
            return callback.ok(acls)

        return callback.ok(acls)

    def _handle_acl(self, *args, callback=default_callback, **kwargs):
        """ Should be overridden by child class. """
        return callback.ok()

    @object_lock()
    @one_time_policy_run
    @object_changelog("add acl {acl}")
    def add_acl(self, acls: Union[List,str,None]=None, *args,
        callback=default_callback, **kwargs):
        """ Add ACL(s) to object.

        The policies of this hook run once for the command and not once
        per object. That is what one_time_policy_run is for, and it sat
        on write_acl_changes(), which is per object -- so a walk asked
        them again for every one of them. An auth_on_action policy
        would then want the user to authenticate again in the middle of
        a walk over fourteen thousand of them, over and over. Whoever
        runs the command answers for the command.
        """
        if acls is not None:
            kwargs['acls'] = acls
        # Ask here and not in handle_acl(): recursive ACLs and default
        # ACLs call handle_acl() once per object, this method once per
        # command.
        if not kwargs.get("force", False):
            try:
                self.check_given_acls("add", **kwargs)
            except OTPmeException as e:
                return callback.error(str(e))
        msg = _("Add ACL '{acls}' to {object_type} '{object_name}'?: ")
        msg = msg.format(acls=get_acls_string(acls or kwargs.get("raw_acls")),
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg,
                                        force=kwargs.get("force", False),
                                        callback=callback):
            return callback.abort()
        # No transaction for recursive ACLs: it would hold every object
        # of the tree until the end of the walk, and a tree is as big as
        # it is. handle_acl() writes each object as soon as it is done
        # with it instead.
        #
        # Blocks of two hundred under one transaction were tried and
        # bought nothing (19:53 against 19:36 over 28095 users): a
        # transaction defers the writes, it does not batch them.
        # write_cached_objects() still calls _write() per object, so the
        # index update and the cache invalidation are paid per object
        # either way.
        return self.handle_acl("add", *args, callback=callback, **kwargs)

    @object_lock()
    @one_time_policy_run
    @object_changelog("del acl {acl}")
    def del_acl(self, acls: Union[List,str,None]=None, *args,
        callback=default_callback, **kwargs):
        """ Delete ACL(s) from object. See add_acl() for the policies. """
        if acls is not None:
            kwargs['acls'] = acls
        # Ask here and not in handle_acl(): recursive ACLs and default
        # ACLs call handle_acl() once per object, this method once per
        # command.
        if not kwargs.get("force", False):
            try:
                self.check_given_acls("del", **kwargs)
            except OTPmeException as e:
                return callback.error(str(e))
        msg = _("Delete ACL '{acls}' from {object_type} '{object_name}'?: ")
        msg = msg.format(acls=get_acls_string(acls or kwargs.get("raw_acls")),
                        object_type=self.type,
                        object_name=self.name)
        if not self.ask_change_confirmation(msg,
                                        force=kwargs.get("force", False),
                                        callback=callback):
            return callback.abort()
        # No transaction, see add_acl().
        return self.handle_acl("del", *args, callback=callback, **kwargs)

    @object_lock()
    @one_time_policy_run
    def write_acl_changes(self, callback=default_callback):
        """ Write what an ACL walk changed here, and let go of it.

        A walk reads and changes every object below the one it was
        called on. An object that is only marked as modified stays in
        memory until somebody writes it (cache.add_modified_object()),
        which for a walk means the whole tree, until the command ends --
        and a command that does not end writes nothing at all.

        So whoever is done with an object writes it here. Nothing to do
        where it was not changed, or where a transaction is running:
        what it collects and when it writes is its business.
        """
        if not self._modified:
            return True
        if not self.no_transaction:
            if backend.get_transaction():
                return True
        try:
            #self._write(callback=callback, wait_for_cluster_writes=False)
            self._write(callback=callback)
        except Exception as e:
            log_msg = _("Error writing {object_type} config: {object_oid}: {e}", log=True)[1]
            log_msg = log_msg.format(object_type=self.type,
                                    object_oid=self.oid, e=e)
            logger.critical(log_msg)
            return False
        # Written, so nothing has to hold it anymore. Whoever ends the
        # command walks its own list of OIDs and finds this one gone
        # (JobCallback.write_modified_objects()).
        self.reset_modified()
        cache.remove_modified_object(self.oid)
        return True

    def handle_one_acl(
        self,
        action: str,
        acl: Union[str,None]=None,
        raw_acl: Union[str,None]=None,
        owner_type: Union[str,None]=None,
        owner_name: Union[str,None]=None,
        owner_uuid: Union[str,None]=None,
        ignore_unknown_owner: bool=False,
        object_types: Union[List,None]=None,
        recursive_acls: bool=False,
        valid_acl: bool=True,
        first_call: bool=True,
        raise_exception: bool=False,
        progress: str="",
        acl_owners: Union[dict,None]=None,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        ):
        """ Put one ACL on this object, or take it off again.

        The part of handle_acl() that is about a single ACL: work out
        who it belongs to, whether this object supports it, and write it
        into self.acls. Everything that is about the object rather than
        the ACL -- the permission check, the policies, the walk into the
        members, the writing -- stays there and happens once, however
        many ACLs there are.

        Returns whether the object changed, the decoded ACL, and the
        error text of an ACL this object does not support (which is not
        always an error, see below).

        Raises where handle_acl() used to answer with callback.error():
        one bad ACL in a list must not look like a result.
        """
        exception = None
        object_modified = False
        if acl_owners is None:
            acl_owners = {}

        _acl, raw_acl, owner_type, owner_uuid = self.resolve_acl(action,
                                    acl=acl,
                                    raw_acl=raw_acl,
                                    owner_type=owner_type,
                                    owner_name=owner_name,
                                    owner_uuid=owner_uuid,
                                    ignore_unknown_owner=ignore_unknown_owner,
                                    acl_owners=acl_owners)

        # Check if this object supports the ACL.
        if valid_acl:
            acl_supported = self.check_supported_acl(acl=_acl)
            if not acl_supported:
                valid_acl = False
                # An unsupported ACL is only an error if its added explicitly
                # (not recursive) to this object or if this is not the first
                # call of an recursive call of _handle_acl(). E.g. adding the
                # ACL "+token:edit" recursive to a site is a valid call because
                # the ACL will be added to all supported objects of the site
                # but not to the site itself.
                if not recursive_acls or (recursive_acls and not first_call):
                    exception = _("Unsupported ACL: {object_oid}: {acl_id}")
                    exception = exception.format(object_oid=self.oid, acl_id=_acl.id)
                    if raise_exception:
                        raise ValueError(exception)

        # Add ACL (or default ACL) to the object if there was no exception.
        if valid_acl and raw_acl:
            def get_resolved_acl():
                """ The ACL with the name of its owner, for the message.

                Built where the message is sent and nowhere else,
                because that is all it is for, see lookup_acl_owner().
                """
                # FIXME: add full object path or OID instead of rel_path!!!?
                object_desc = lookup_acl_owner(owner_uuid, acl_owners,
                                                owner_type)[1]
                if not object_desc:
                    object_desc = owner_uuid
                acl_desc = otpme_acl.resolve_aclgroup_acl(_acl.id)
                return f"{owner_type}:{object_desc}:{acl_desc}"

            object_match = True
            if object_types and self.type not in object_types:
                object_match = False

            if object_match:
                if action == "add":
                    # Add ACL.
                    if raw_acl not in self.acls:
                        self.acls.append(raw_acl)
                        now = time.time_ns()
                        self.acl_journal.append([now, action, raw_acl])
                        object_modified = True
                        if verbose_level > 0:
                            msg = _("Adding ACL {resolved_acl} to {object_oid}")
                            msg = msg.format(resolved_acl=get_resolved_acl(),
                                            object_oid=self.oid)
                            callback.send(f"{progress}{msg}")
                else:
                    # Remove ACL.
                    if raw_acl in self.acls:
                        object_modified = True
                        if verbose_level > 0:
                            msg = _("Removing ACL {resolved_acl} from {object_oid}")
                            msg = msg.format(resolved_acl=get_resolved_acl(),
                                            object_oid=self.oid)
                            callback.send(f"{progress}{msg}")
                        self.acls.remove(raw_acl)
                        now = time.time_ns()
                        self.acl_journal.append([now, action, raw_acl])

        return object_modified, _acl, exception

    def resolve_acl(
        self,
        action: str,
        acl: Union[str,None]=None,
        raw_acl: Union[str,None]=None,
        owner_type: Union[str,None]=None,
        owner_name: Union[str,None]=None,
        owner_uuid: Union[str,None]=None,
        ignore_unknown_owner: bool=False,
        acl_owners: Union[dict,None]=None,
        ):
        """ Decode one ACL and find its owner.

        The part of handle_one_acl() that does not depend on the object:
        add_acl() and del_acl() run it for every ACL before they ask,
        so a typo is refused before the question and not after it.

        Returns the decoded ACL, the raw ACL, the owner type and the
        owner UUID. Raises OTPmeException.
        """
        if acl_owners is None:
            acl_owners = {}

        if raw_acl:
            # Load raw ACL.
            try:
                _acl = otpme_acl.decode(raw_acl)
            except Exception as e:
                msg, log_msg = _("Error decoding raw ACL: {raw_acl}: {exception}", log=True)
                msg = msg.format(raw_acl=raw_acl, exception=e)
                log_msg = log_msg.format(raw_acl=raw_acl, exception=e)
                logger.critical(log_msg)
                raise OTPmeException(msg) from e
            owner_type = _acl.owner_type
            owner_uuid = _acl.owner_uuid
            if not ignore_unknown_owner:
                if action == "add":
                    if not lookup_acl_owner(owner_uuid, acl_owners,
                                            owner_type)[0]:
                        msg = _("Cannot add ACL for unknown owner: {owner_uuid}: {acl}")
                        msg = msg.format(owner_uuid=owner_uuid, acl=raw_acl)
                        raise OTPmeException(msg)
        # Try to get object type and UUID from ACL.
        elif not owner_type and not owner_uuid:
            try:
                _acl = otpme_acl.decode(acl)
            except Exception as e:
                msg, log_msg = _("Error decoding ACL: {acl}: {exception}", log=True)
                msg = msg.format(acl=acl, exception=e)
                log_msg = log_msg.format(acl=acl, exception=e)
                logger.critical(log_msg)
                raise OTPmeException(msg) from e

            owner_type = _acl.owner_type
            owner_uuid = _acl.owner_uuid
            if owner_type and owner_uuid:
                raw_acl = _acl.raw

        # Try to get owner UUID from backend.
        if owner_type and not owner_uuid:
            # FIXME: how to add tokens from other realms and roles from other realms!?
            search_value = owner_name
            if owner_type == "token":
                search_attribute = "rel_path"
                search_site = None
            elif owner_name.startswith("/"):
                # The full path, unit and all.
                search_attribute = "path"
                search_site = None
            elif "/" in owner_name:
                # <site>/<name>, the way list_acls prints a role and
                # otpme_acl.decode() reads it. It was taken for a path,
                # which always starts with a slash, and found nothing.
                search_site, search_value = owner_name.split("/", 1)
                search_attribute = "name"
            else:
                search_attribute = "name"
                search_site = config.site

            result = backend.search(attribute=search_attribute,
                                    value=search_value,
                                    object_type=owner_type,
                                    realm=self.realm,
                                    site=search_site)
            if not result:
                msg, log_msg = _("Unknown {owner_type}: {owner_name}", log=True)
                msg = msg.format(owner_type=owner_type, owner_name=owner_name)
                log_msg = log_msg.format(owner_type=owner_type, owner_name=owner_name)
                logger.critical(log_msg)
                raise OTPmeException(msg)
            if len(result) > 1:
                msg, log_msg = _("Found multiple objects for '{owner_name}': {result_list}", log=True)
                msg = msg.format(owner_name=owner_name, result_list=', '.join(result))
                log_msg = log_msg.format(owner_name=owner_name, result_list=', '.join(result))
                logger.critical(log_msg)
                raise OTPmeException(msg)
            owner_uuid = result[0]

        # Try to get owner type from backend.
        if owner_uuid and not owner_type:
            owner_type = lookup_acl_owner(owner_uuid, acl_owners)[0]
            if not owner_type:
                msg = _("Unknown object: {owner_uuid}")
                msg = msg.format(owner_uuid=owner_uuid)
                raise OTPmeException(msg)

        # If we got the required values not as attributes and not from
        # the ACL string we cannot continue.
        if not (owner_type and owner_name) and not owner_uuid:
            msg = _("Need at least <owner_type> + <owner_name> or <owner_uuid>")
            raise OTPmeException(msg)

        # Build raw ACL if needed.
        if not raw_acl:
            raw_acl = f"{owner_type}:{owner_uuid}:{acl}"
            # Load raw ACL.
            try:
                _acl = otpme_acl.decode(raw_acl)
            except Exception as e:
                msg, log_msg = _("Error decoding raw ACL: {acl}: {exception}", log=True)
                msg = msg.format(acl=acl, exception=e)
                log_msg = log_msg.format(acl=acl, exception=e)
                logger.critical(log_msg)
                raise OTPmeException(msg) from e
            # An ACL group given by name is kept by its UUID.
            if _acl.aclgroup_uuid:
                raw_acl = _acl.raw

        return _acl, raw_acl, owner_type, owner_uuid

    def check_given_acls(
        self,
        action: str,
        acls: Union[List,str,None]=None,
        raw_acls: Union[List,str,None]=None,
        owner_type: Union[str,None]=None,
        owner_name: Union[str,None]=None,
        owner_uuid: Union[str,None]=None,
        ignore_unknown_owner: bool=False,
        recursive_acls: bool=False,
        **kwargs,
        ):
        """ What handle_acl() would refuse on its first object, before
        add_acl() or del_acl() ask: an ACL that cannot be decoded, an
        unknown owner or ACL group, and an ACL this object does not
        support. A recursive walk (-r) takes an ACL its first object does
        not support, see handle_one_acl().

        Only where they ask, i.e. without force. The calls from within a
        walk (inherit_default_acl() and alike) pass force, and they skip
        an ACL the object does not support on purpose.

        Raises OTPmeException.
        """
        if isinstance(acls, str):
            acls = [acls]
        if isinstance(raw_acls, str):
            raw_acls = [raw_acls]
        acl_owners = {}
        given = [{'raw_acl': x} for x in raw_acls or []]
        given += [{'acl': x} for x in acls or []]
        for x in given:
            _acl = self.resolve_acl(action,
                                owner_type=owner_type,
                                owner_name=owner_name,
                                owner_uuid=owner_uuid,
                                ignore_unknown_owner=ignore_unknown_owner,
                                acl_owners=acl_owners,
                                **x)[0]
            if recursive_acls:
                continue
            if self.check_supported_acl(acl=_acl):
                continue
            msg = _("Unsupported ACL: {object_oid}: {acl_id}")
            msg = msg.format(object_oid=self.oid, acl_id=_acl.id)
            raise OTPmeException(msg)

    def handle_acl(
        self,
        action: str,
        acls: Union[List,str,None]=None,
        raw_acls: Union[List,str,None]=None,
        owner_type: Union[str,None]=None,
        owner_name: Union[str,None]=None,
        owner_uuid: Union[str,None]=None,
        ignore_unknown_owner: bool=False,
        object_types: Union[List,None]=None,
        recursive_acls: bool=False,
        apply_default_acls: bool=False,
        _acl_objects_changed: int=0,
        _acl_progress: Union[dict,None]=None,
        _acl_owners: Union[dict,None]=None,
        raise_exception: bool=False,
        force: bool=False,
        # How many workers walk the members, where a walk has any and
        # there are enough of them (worker_pool.get_worker_count()). Carried
        # through because the command says it and the unit uses it.
        procs: Union[int,None]=None,
        verify_acls: bool=True,
        run_policies: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Handle ACL add/del.

        Takes a list of ACLs and not one, because a walk is what costs:
        every object of the tree is read and written once per call, so
        somebody who wants three ACLs on every user of a site should not
        pay for three walks (see site.py, which used to ask for one ACL
        at a time).
        """
        if object_types is None:
            object_types = []
        if _acl_owners is None:
            # The names of the ACL owners, for the messages. Made here
            # and handed down, so a walk looks each of them up once
            # and not once per object, see handle_one_acl().
            _acl_owners = {}
        # One ACL is a list of one.
        if isinstance(acls, str):
            acls = [acls]
        if isinstance(raw_acls, str):
            raw_acls = [raw_acls]
        if acls is None:
            acls = []
        if raw_acls is None:
            raw_acls = []
        valid_acl = True
        exception = None
        object_modified = False

        if action == "add":
            check_acl = "add:acl"
            policy_hook = "add_acl"
        else:
            check_acl = "delete:acl"
            policy_hook = "del_acl"

        if verify_acls:
            if not self.verify_acl(check_acl):
                exception = denied_msg(self, check_acl)
                valid_acl = False
                # Whatever the verbosity: this is the reason an object
                # of a walk was left out, and a walk that silently does
                # less than it was asked to looks like one that worked.
                if _acl_objects_changed:
                    callback.send(exception, exception=PermissionDenied)

        # A count above zero means somebody above us in the recursion
        # has already changed an object, so this is not the first call
        # and the policies of the command have run.
        if not _acl_objects_changed:
            if run_policies:
                try:
                    self.run_policies("modify",
                                    force=force,
                                    callback=callback,
                                    _caller=_caller)
                    self.run_policies(policy_hook,
                                    force=force,
                                    callback=callback,
                                    _caller=_caller)
                except Exception as e:
                    msg = str(e)
                    return callback.error(msg)

        # Where we are in the list of objects the caller walks. Said
        # with every message, because a walk over some thousand objects
        # that only names them says nothing about how far it got.
        progress = ""
        if _acl_progress:
            progress = "[{pos}/{total}] "
            progress = progress.format(pos=_acl_progress['pos'],
                                    total=_acl_progress['total'])

        # Put every ACL on this object while we have it. The walk below
        # then happens once, however many there are.
        first_call = not _acl_objects_changed
        decoded_acls = []
        for x_raw_acl in raw_acls:
            try:
                x_modified, x_acl, x_exception = self.handle_one_acl(action,
                                        raw_acl=x_raw_acl,
                                        owner_type=owner_type,
                                        owner_name=owner_name,
                                        owner_uuid=owner_uuid,
                                        ignore_unknown_owner=ignore_unknown_owner,
                                        object_types=object_types,
                                        recursive_acls=recursive_acls,
                                        valid_acl=valid_acl,
                                        first_call=first_call,
                                        raise_exception=raise_exception,
                                        progress=progress,
                                        acl_owners=_acl_owners,
                                        verbose_level=verbose_level,
                                        callback=callback)
            except OTPmeException as e:
                return callback.error(str(e))
            if x_modified:
                object_modified = True
            if x_exception and not exception:
                exception = x_exception
            decoded_acls.append(x_acl)
        for x_acl_id in acls:
            try:
                x_modified, x_acl, x_exception = self.handle_one_acl(action,
                                        acl=x_acl_id,
                                        owner_type=owner_type,
                                        owner_name=owner_name,
                                        owner_uuid=owner_uuid,
                                        ignore_unknown_owner=ignore_unknown_owner,
                                        object_types=object_types,
                                        recursive_acls=recursive_acls,
                                        valid_acl=valid_acl,
                                        first_call=first_call,
                                        raise_exception=raise_exception,
                                        progress=progress,
                                        acl_owners=_acl_owners,
                                        verbose_level=verbose_level,
                                        callback=callback)
            except OTPmeException as e:
                return callback.error(str(e))
            if x_modified:
                object_modified = True
            if x_exception and not exception:
                exception = x_exception
            decoded_acls.append(x_acl)

        # Note that this object was touched. As a count and not as a
        # list of what was touched: the only question anybody asks of
        # it is whether it is still zero, and a list that grows with
        # every object of a tree is searched once per object -- which
        # is a walk that gets slower the further it gets.
        if object_modified:
            _acl_objects_changed += 1

        # Call child class method (e.g. to inherit ACLs)
        add_status = self._handle_acl(action, decoded_acls,
                                    force=force,
                                    _caller=_caller,
                                    run_policies=run_policies,
                                    verify_acls=verify_acls,
                                    object_types=object_types,
                                    recursive_acls=recursive_acls,
                                    apply_default_acls=apply_default_acls,
                                    _acl_objects_changed=_acl_objects_changed,
                                    _acl_owners=_acl_owners,
                                    procs=procs,
                                    verbose_level=verbose_level,
                                    callback=callback, **kwargs)
        if not add_status and not exception:
            exception = True

        if exception:
            if _acl_objects_changed:
                if exception is True:
                    return callback.error()
            else:
                # FIXME: We need to investigate all "exception" stuff.
                #        Enabling the if-statement below hides a "Unknown ACL value:"
                #        when calling e.g.  otpme-unit -vv del_acl -r hosts token user1/pass "view:hosts"
                #if verbose_level <= 1 or exception is True:
                if exception is True:
                    # What went wrong was said where it went wrong, so
                    # there is nothing to ask the user to turn on.
                    exception = _("Command failed.")
            return callback.error(exception)

        if object_modified:
            # Every object clears its own ACL cache, at the point where
            # its ACLs are settled: the child class method above had
            # its turn, and what it did to this object is in it.
            cache.clear_acl_cache(object_uuid=self.uuid)
        elif _acl_progress:
            # An object of a walk whose ACLs are already what they
            # should be is not marked as modified. It used to be,
            # whatever happened here, so every object a walk touched
            # was written: the same command run twice wrote the whole
            # tree a second time, every write goes into the cluster
            # journal, and the write waits for the other nodes to take
            # it (Transaction.handle_cluster_journal()). All of that
            # for an ACL that was already there.
            #
            # Only for an object of a walk, which is what _acl_progress
            # says: the object the command names keeps being written
            # either way, so its changelog entry has something to be
            # written with (add_changelog_entry() adds to the instance
            # and leaves the writing to the command).
            return callback.ok()

        # Written by whoever walked us into this: it loaded us and it
        # knows when it is done with us, which is after the default
        # ACLs above as well. The object the command names is written
        # like any other single object, at the end of the command.
        return self._cache(callback=callback)

    def check_auto_disable(self, log=True, **kwargs):
        """ Handle auto disable. """
        if not self.auto_disable:
            return
        if self.auto_disable_start_time == 0:
            return
        if not self._enabled:
            return
        # What the realm needs to run (the admin user, the management
        # accessgroup, ...) is never switched off unattended. A value
        # set before change_auto_disable() refused it does nothing.
        if self.is_special_object():
            return
        disable_time = self.get_auto_disable_time()
        now = time.time()
        if now >= disable_time:
            # An object of another site is disabled by its own site, and
            # we get that from there. Written here it would be a change
            # of ours to an object we do not own. Until it arrives it
            # counts as disabled here, in this instance only (see the
            # enabled property). Its last use, which the "unused" variant
            # goes by, includes the logins on its site and on ours, see
            # the last used sync of hostd.
            object_site = self.get_site()
            if object_site is not None and object_site != config.site:
                self._auto_disable_pending = True
                return True
            # Nor while our site is in maintenance: nothing is written
            # then. It is disabled when the site is out of it.
            if maintenance.is_active():
                self._auto_disable_pending = True
                return True
            callback = JobCallback(name="auto_disable", client="auto_disable")
            try:
                # We are called from the enabled property. So we must not
                # do any network stuff (e.g. node service shutdown).
                # It says no without an exception.
                exception = "refused"
                self.disable(force=True,
                            offline=True,
                            verify_acls=False,
                            run_policies=False,
                            callback=callback)
                object_disabled = not self._enabled
                if object_disabled:
                    self._write()
            except Exception as e:
                exception = e
                object_disabled = False
                config.raise_exception()
            # Its time is over, whether it could be written or not.
            if not object_disabled:
                self._auto_disable_pending = True
            if log:
                if object_disabled:
                    log_msg = _("{object_type} auto-disabled: {object_name}", log=True)[1]
                    log_msg = log_msg.format(object_type=self.type, object_name=self.name)
                    logger.warning(log_msg)
                else:
                    log_msg = _("Cannot auto-disable object: {object_name}: {exception}", log=True)[1]
                    log_msg = log_msg.format(object_name=self.name, exception=exception)
                    logger.critical(log_msg)
                    return False
        return True

    @check_acls(['edit:auto_disable'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change auto disable to {auto_disable}")
    def change_auto_disable(
        self,
        auto_disable: Union[str, int],
        unused: bool=False,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change auto disable value. """
        # The 0 that removes it comes as a string from the command line.
        if str(auto_disable) in ("0", ""):
            auto_disable = 0
        if auto_disable != 0:
            if self.is_special_object():
                msg = _("{object_type} '{object_name}' is a base or internal object and is never auto-disabled.")
                msg = msg.format(object_type=self.type, object_name=self.name)
                return callback.error(msg)
            try:
                # Check if given date string is valid.
                units.string2unixtime(auto_disable, time.time())
            except Exception as e:
                msg = _("Invalid date string: {error}")
                msg = msg.format(error=e)
                return callback.error(msg)
            # A date does not depend on the last use.
            if unused and not str(auto_disable).startswith("+"):
                msg = _("-u needs a relative time like +30D.")
                return callback.error(msg)
            if unused and not self.track_last_used:
                msg = _("{object_type} does not keep its last use, so -u cannot apply to it.")
                msg = msg.format(object_type=self.type)
                return callback.error(msg)

        msg = _("Change auto disable of {object_type} '{object_name}' to '{auto_disable}'?: ")
        msg = msg.format(object_type=self.type,
                        object_name=self.name,
                        auto_disable=auto_disable)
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

        if auto_disable == 0:
            self.auto_disable = ""
            self.del_index('auto_disable')
        else:
            self.unused_disable = unused
            self.auto_disable = auto_disable
            self.auto_disable_start_time = time.time()
            self.update_index('auto_disable', True)

        # Clear hostd dict.
        try:
            multiprocessing.auto_disable_times.pop(self.uuid)
        except KeyError:
            pass

        return self._cache(callback=callback)

    @check_acls(['edit:auto_delete'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change auto delete to {auto_delete}")
    def change_auto_delete(
        self,
        auto_delete: Union[str, int],
        unused: bool=False,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change when the object deletes itself. hostd deletes it on
        the master node of its site, see process_auto_delete(). """
        # The 0 that removes it comes as a string from the command line.
        if str(auto_delete) in ("0", ""):
            auto_delete = 0
        if auto_delete != 0:
            if not self.auto_delete_supported:
                msg = _("{object_type} '{object_name}' cannot be auto-deleted.")
                msg = msg.format(object_type=self.type, object_name=self.name)
                return callback.error(msg)
            if self.is_special_object():
                msg = _("{object_type} '{object_name}' is a base or internal object and is never auto-deleted.")
                msg = msg.format(object_type=self.type, object_name=self.name)
                return callback.error(msg)
            try:
                # Check if given date string is valid.
                units.string2unixtime(auto_delete, time.time())
            except Exception as e:
                msg = _("Invalid date string: {error}")
                msg = msg.format(error=e)
                return callback.error(msg)
            # A date does not depend on the last use.
            if unused and not str(auto_delete).startswith("+"):
                msg = _("-u needs a relative time like +30D.")
                return callback.error(msg)
            if unused and not self.track_last_used:
                msg = _("{object_type} does not keep its last use, so -u cannot apply to it.")
                msg = msg.format(object_type=self.type)
                return callback.error(msg)

        msg = _("Change auto delete of {object_type} '{object_name}' to '{auto_delete}'?: ")
        msg = msg.format(object_type=self.type,
                        object_name=self.name,
                        auto_delete=auto_delete)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_auto_delete",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        if auto_delete == 0:
            self.auto_delete = ""
            self.unused_delete = False
            self.auto_delete_start_time = 0.0
            self.del_index('auto_delete')
        else:
            self.unused_delete = unused
            self.auto_delete = auto_delete
            self.auto_delete_start_time = time.time()
            self.update_index('auto_delete', True)

        # Clear hostd dict.
        try:
            multiprocessing.auto_delete_times.pop(self.uuid)
        except KeyError:
            pass

        return self._cache(callback=callback)

    def process_auto_delete(self, callback: JobCallback=default_callback):
        """ Delete the object if its time is up. True if it was deleted.

        Run by hostd on the master node of the site of the object. It
        goes through delete(), as "otpme-<type> del" does: what that
        does on top (the trash, the members, the owner of a token)
        happens as with a delete by hand. Returns None if the time is
        not up, False if it could not be deleted. """
        if not self.auto_delete:
            return None
        if not self.auto_delete_supported:
            return None
        # Set before change_auto_delete() refused it.
        if self.is_special_object():
            return None
        # An object of another site is deleted by its own site.
        object_site = self.get_site()
        if object_site is not None and object_site != config.site:
            return None
        if time.time() < self.get_auto_delete_time():
            return None
        if self.type == "token":
            object_name = self.rel_path
        else:
            object_name = self.name
        add_to_trash = self.get_config_parameter("auto_delete_objects_to_trash")
        try:
            result = self.delete(force=True,
                                verify_acls=False,
                                run_policies=False,
                                add_to_trash=bool(add_to_trash),
                                callback=callback)
        except Exception as e:
            config.raise_exception()
            log_msg = _("Cannot auto-delete {object_type} {object_name}: {error}", log=True)[1]
            log_msg = log_msg.format(object_type=self.type,
                                    object_name=object_name,
                                    error=e)
            logger.critical(log_msg)
            return False
        if not result:
            log_msg = _("Cannot auto-delete {object_type} {object_name}.", log=True)[1]
            log_msg = log_msg.format(object_type=self.type,
                                    object_name=object_name)
            logger.critical(log_msg)
            return False
        log_msg = _("Auto-deleted {object_type} {object_name}.", log=True)[1]
        log_msg = log_msg.format(object_type=self.type,
                                object_name=object_name)
        logger.warning(log_msg)
        audit_logger = config.audit_logger
        if audit_logger:
            audit_logger.info(f"{config.daemon_name}: {log_msg}")
        return True

    @staticmethod
    def parse_auto_remove(auto_remove: Union[str,None]):
        """ Get the time a member is to leave at from --auto-remove.

        Returns None without a value, 0 for "0" (no auto remove), else
        the time. A relative time (+1D) counts from now. A time that is
        over already is refused: the member would leave at once.
        Raises OTPmeException for a value that is no time.
        """
        if auto_remove is None:
            return None
        if str(auto_remove) in ("0", ""):
            return 0
        try:
            remove_time = units.string2unixtime(str(auto_remove), time.time())
        except Exception as e:
            msg = _("Invalid date string: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        if remove_time <= time.time():
            msg = _("Auto remove time is in the past: {auto_remove}")
            msg = msg.format(auto_remove=auto_remove)
            raise OTPmeException(msg)
        return remove_time

    def change_member_auto_remove(
        self,
        member_list: str,
        member_uuid: str,
        member_name: str,
        remove_time: Union[float,int],
        force: bool=False,
        callback: JobCallback=default_callback,
        ):
        """ Change the auto remove time of a member that is in already. """
        if remove_time:
            when = datetime.datetime.fromtimestamp(remove_time)
            when = when.strftime('%d.%m.%Y %H:%M:%S')
            msg = _("{member} is already in {object_type} '{object_name}'. Remove it at {time}?: ")
            msg = msg.format(member=member_name,
                            object_type=self.type,
                            object_name=self.name,
                            time=when)
        else:
            if self.get_auto_remove_time(member_list, member_uuid) is None:
                msg = _("{member} is already in {object_type} '{object_name}' and has no auto remove.")
                msg = msg.format(member=member_name,
                                object_type=self.type,
                                object_name=self.name)
                return callback.error(msg, exception=AlreadyExists)
            msg = _("{member} is already in {object_type} '{object_name}'. Keep it there?: ")
            msg = msg.format(member=member_name,
                            object_type=self.type,
                            object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()
        self.set_auto_remove(member_list, member_uuid, remove_time)
        return self._cache(callback=callback)

    def set_auto_remove(self, member_list: str, member_uuid: str,
        remove_time: Union[float,int]):
        """ Let a member of member_list (e.g. tokens) leave at remove_time.

        0 takes it back. The caller writes the object.
        """
        key = f"{member_list}:{member_uuid}"
        if remove_time:
            self.auto_remove[key] = float(remove_time)
        elif key in self.auto_remove:
            self.auto_remove.pop(key)
        self._update_auto_remove_index()

    def clear_auto_remove(self, member_list: str, member_uuid: str):
        """ A member that left takes its auto remove time with it. """
        key = f"{member_list}:{member_uuid}"
        if key not in self.auto_remove:
            return False
        self.auto_remove.pop(key)
        self._update_auto_remove_index()
        return True

    def get_auto_remove_time(self, member_list: str, member_uuid: str):
        """ When the member leaves, or None. """
        return self.auto_remove.get(f"{member_list}:{member_uuid}")

    def _update_auto_remove_index(self):
        if len(self.auto_remove) > 0:
            self.update_index('auto_remove', True)
        else:
            self.del_index('auto_remove')

    def get_orphan_auto_removes(self):
        """ Auto remove times of members that are not members any more. """
        orphans = []
        for key in list(self.auto_remove):
            member_list, member_uuid = key.split(":", 1)
            members = getattr(self, member_list, None)
            if members is None or member_uuid not in members:
                orphans.append(key)
        return orphans

    def process_auto_remove(self, callback: JobCallback=default_callback):
        """ Remove the members whose time is up.

        Run by hostd on the master node of the site of the object. A
        member goes through the remove method of its list, so what that
        does on top (share notifications, the tokens of the SSO portal,
        signatures) happens as with a remove by hand.
        """
        now = time.time()
        object_changed = False
        removed = []
        for key, remove_time in list(self.auto_remove.items()):
            if remove_time > now:
                continue
            member_list, member_uuid = key.split(":", 1)
            members = getattr(self, member_list, None)
            # Gone some other way already.
            if members is None or member_uuid not in members:
                self.clear_auto_remove(member_list, member_uuid)
                object_changed = True
                continue
            try:
                method_name, arg_name = AUTO_REMOVE_METHODS[member_list]
            except KeyError:
                log_msg = _("Auto remove: unknown member list: {object_type}: {object_name}: {member_list}", log=True)[1]
                log_msg = log_msg.format(object_type=self.type,
                                        object_name=self.name,
                                        member_list=member_list)
                logger.warning(log_msg)
                continue
            member = backend.get_object(uuid=member_uuid)
            if not member:
                # A member that is gone is an orphan, and leaves with
                # its time through remove_orphans().
                continue
            if member.type == "token":
                member_name = member.rel_path
            else:
                member_name = member.name
            # A token by its path: the remove methods of a share want
            # one, and the one of a role takes the user for its share
            # notifications from it. A role by its UUID, which every
            # remove_role() takes and which names a role of another
            # site as well. A host or device by its UUID too.
            if member.type == "token":
                arg_value = member.rel_path
            else:
                arg_value = member_uuid
            method = getattr(self, method_name)
            method_kwargs = {arg_name: arg_value}
            try:
                result = method(force=True,
                                verify_acls=False,
                                run_policies=False,
                                callback=callback,
                                **method_kwargs)
            except Exception as e:
                config.raise_exception()
                result = False
                log_msg = _("Cannot auto-remove {member} from {object_type} {object_name}: {error}", log=True)[1]
                log_msg = log_msg.format(member=member_name,
                                        object_type=self.type,
                                        object_name=self.name,
                                        error=e)
                logger.critical(log_msg)
                continue
            if not result:
                log_msg = _("Cannot auto-remove {member} from {object_type} {object_name}.", log=True)[1]
                log_msg = log_msg.format(member=member_name,
                                        object_type=self.type,
                                        object_name=self.name)
                logger.critical(log_msg)
                continue
            # The remove method took the time with it, see
            # clear_auto_remove().
            self.clear_auto_remove(member_list, member_uuid)
            object_changed = True
            removed.append(member_name)
            log_msg = _("Auto-removed {member} from {object_type} {object_name}.", log=True)[1]
            log_msg = log_msg.format(member=member_name,
                                    object_type=self.type,
                                    object_name=self.name)
            logger.warning(log_msg)
            audit_logger = config.audit_logger
            if audit_logger:
                audit_logger.info(f"{config.daemon_name}: {log_msg}")
        if object_changed:
            self._write(callback=callback)
        return removed

    @cli.check_rapi_opts()
    def list_auto_remove(
        self,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Show the members that leave on their own, and when. """
        lines = []
        for key in sorted(self.auto_remove,
                        key=lambda x: self.auto_remove[x]):
            member_list, member_uuid = key.split(":", 1)
            # Only what the list itself may be seen with.
            if not self.verify_acl(f"view:{member_list}"):
                continue
            member = backend.get_object(uuid=member_uuid)
            if member:
                member_name = member.rel_path if member.type == "token" else member.name
            else:
                member_name = member_uuid
            remove_time = datetime.datetime.fromtimestamp(self.auto_remove[key])
            remove_time = remove_time.strftime('%d.%m.%Y %H:%M:%S')
            lines.append(f"{member_list}\t{member_name}\t{remove_time}")
        if _caller == "CLIENT":
            return callback.ok("\n".join(lines))
        return callback.ok(lines)

    @check_acls(acls=['edit:secret'])
    @object_lock(full_lock=True)
    @audit_log()
    @object_changelog("change secret")
    def change_secret(
        self,
        secret: Union[str,None]=None,
        auto_secret: bool=False,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change object secret """
        msg = _("Change secret of {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_secret",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        # Call child class method that may return a new secret or just do some
        # other checks. If the method returns a string its used as the new
        # secret if the method returns False we abort secret changing else we
        # continue as usual.
        try:
            x = self._change_secret(secret=secret,
                                    pre=True,
                                    force=force,
                                    callback=callback,
                                    **kwargs)
            if isinstance(x, str):
                secret = x
            if x is False:
                return callback.abort()
        except Exception:
            pass

        if not secret and not auto_secret:
            answer = False
            while not answer:
                answer = callback.ask("Use auto-generated secret?: ")
            if answer.lower() == "y":
                auto_secret = True

        if auto_secret:
            secret = stuff.gen_secret(self.secret_len)

        if not secret:
            while True:
                new_secret1 = callback.askpass("New secret: ")
                new_secret1 = new_secret1.replace(" ", "")
                new_secret2 = callback.askpass("Re-type secret: ")
                new_secret2 = new_secret2.replace(" ", "")
                if new_secret1 == new_secret2:
                    secret = new_secret1
                    break
                else:
                    return callback.error("Sorry, secrets do not match.")

        # Make sure secret is a string.
        secret = str(secret)
        # Remove spaces from secret (e.g. when pasting from yubico tool)
        secret = secret.replace(" ", "")

        # Run child class method (e.g. handle token specific stuff when
        # changing the secret)
        try:
            if not self._change_secret(secret=secret,
                                    force=force,
                                    callback=callback,
                                    **kwargs):
                return callback.abort()
        except Exception:
            pass

        # Set new secret
        self.secret = secret

        if auto_secret:
            msg = _("New secret: {secret}")
            msg = msg.format(secret=secret)
            callback.send(msg)

        return self._cache(callback=callback)

    @check_acls(acls=['view_all:secret'])
    @audit_log()
    def show_secret(
        self,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Show object secret. """
        if run_policies:
            try:
                self.run_policies("show_secret",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)
        try:
            self.secret
        except Exception:
            return callback.error()
        return callback.ok(self.secret)

    def get_cert(
        self,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Return certificate as base64. """
        if not self.cert:
            msg = _("{object_name} does not have a certificate.")
            msg = msg.format(object_name=self.name)
            return callback.error(msg)
        return callback.ok(self.cert)

    @check_acls(acls=['view_all:key'])
    @audit_log()
    def get_cert_key(
        self,
        passphrase: Union[str,None]=None,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Return private key. optionally encrypted with <passphrase>. """
        if not self.key:
            msg = _("{object_name} does not have a private key.")
            msg = msg.format(object_name=self.name)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("get_cert_key",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        if passphrase:
            _cert = SSLCert(key=self.key)
            key = _cert.encrypt_key(passphrase=passphrase)
        else:
            key = self.key
        return callback.ok(key)

    def get_ca_chain(
        self,
        crl: Union[str,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Return CA chain needed to verify object certificate. """
        from otpme.lib.pki import utils
        if not self.cert:
            msg = _("{object_name} does not have a certificate.")
            msg = msg.format(object_name=self.name)
            return callback.error(msg)
        cert_chain = utils.get_ca_chain(self.cert, crl=crl)
        return callback.ok(cert_chain)

    @check_acls(acls=['move'])
    @object_lock(full_lock=True)
    # Besides we dont need a transaction for object moves it keeps object
    # locks longer than needed and slows down other jobs while moving.
    #@backend.transaction
    @audit_log()
    @object_changelog("move to {new_unit}")
    def move(
        self,
        new_unit: str,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Change object unit. """
        lock_caller = "move"
        if new_unit == "":
            return callback.error("Missing unit.")
        # Remove tailing slash.
        if new_unit.endswith("/"):
            new_unit = new_unit[:-1]

        if new_unit.startswith("/"):
            path_data = oid.resolve_path(new_unit, object_type="user")
            new_site = path_data['site']
            if new_site != self.site:
                msg = _("Cross-site moves are not supported by this object.")
                return callback.error(msg)
        else:
            # Build absolute path.
            new_unit = f"/{self.realm}/{self.site}/{new_unit}"

        # Get regex to check if name is valid.
        if not oid.check_path("unit", new_unit):
            return callback.error("Invalid new unit.")

        # Get new unit.
        from otpme.lib.classes.unit import Unit
        try:
            _new_unit = Unit(path=new_unit)
        except Exception as e:
            msg = _("Invalid unit: {exception}")
            msg = msg.format(exception=e)
            return callback.error(msg)

        if not _new_unit.exists():
            msg = _("Unknown unit: {self}: {new_unit}")
            msg = msg.format(self=self, new_unit=new_unit)
            return callback.error(msg)

        add_acl = f"add:{self.type}"
        if not _new_unit.verify_acl(add_acl):
            msg = denied_msg(_new_unit, add_acl)
            return callback.error(msg, exception=PermissionDenied)

        msg = _("Move {object_type} '{object_name}' to unit '{new_unit}'?: ")
        msg = msg.format(object_type=self.type,
                        object_name=self.name,
                        new_unit=new_unit)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        _new_unit.acquire_lock(lock_caller=lock_caller)
        try:
            if _new_unit.rel_path == self.unit:
                object_type = f"{self.type[0].upper()}{self.type[1:]}"
                msg = _("{object_type} already in unit '{new_unit}'.")
                msg = msg.format(object_type=object_type, new_unit=new_unit)
                return callback.error(msg)
            msg = _("Moving {object_type} {object_path} > {new_unit}...")
            msg = msg.format(object_type=self.type, object_path=self.path, new_unit=new_unit)
            callback.send(msg)
            move_result = self._move(new_unit=_new_unit,
                                    lock_caller=lock_caller,
                                    callback=callback,
                                    force=force,
                                    **kwargs)
        finally:
            _new_unit.release_lock(lock_caller=lock_caller)
        return move_result

    def _move(
        self,
        new_unit: OTPmeBaseObject,
        lock_caller: str,
        run_policies: bool=True,
        keep_acls: Union[bool,None]=None,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change object unit. """
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_unit",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        exception = None
        inherit_acls, \
        inherit_acls_message = self.get_move_acl_inheritance(keep_acls)

        if inherit_acls:
            callback.send(_("* Removing default ACLs of old unit..."))
            try:
                status = self.inherit_acls(remove=True,
                                            apply_default_acls=True,
                                            recursive_acls=True,
                                            verbose_level=2,
                                            callback=callback)
                if not status and not exception:
                    exception = True
            except Exception as e:
                config.raise_exception()
                exception = _("Error removing unit default ACLs: {exception}")
                exception = exception.format(exception=e)
        else:
            if inherit_acls_message:
                msg = _("* NOT applying/removing default ACLs of new/old unit: {inherit_acls_message}")
                msg = msg.format(inherit_acls_message=inherit_acls_message)
                callback.send(msg)

        # Clear old object from caches.
        cache.clear(self.oid)

        # Set new unit.
        self.unit = new_unit.rel_path
        self.unit_uuid = new_unit.uuid

        # Remember old OID for move.
        old_oid = self.oid

        # Reset path.
        self.path = None
        self.set_path()
        # Reset Unit.
        self.set_unit()
        # Set new OID and switch lock.
        self.set_oid(switch_lock=True, lock_caller=lock_caller)

        # Do backend move/rename.
        try:
            backend.rename_object(object_id=old_oid,
                                new_object_id=self.oid,
                                cluster=True,
                                no_transaction=self.no_transaction)
        except Exception as e:
            config.raise_exception()
            msg = _("Error renaming {object_type} '{new_name}': {exception}")
            msg = msg.format(object_type=self.type, new_name=new_oid.name, exception=e)
            return callback.error(msg)

        # Update index and extensions.
        self.update_after_move(verbose_level=verbose_level, callback=callback)

        # FIXME: we need an inherit_acls=False + --inherit-acls n option
        if inherit_acls:
            msg = _("* Applying default ACLs of new unit...")
            callback.send(msg)
            try:
                status = self.inherit_acls(apply_default_acls=True,
                                            recursive_acls=True,
                                            verbose_level=2,
                                            callback=callback)
                if not status and not exception:
                    exception = True
            except Exception as e:
                config.raise_exception()
                exception = _("Error adding unit default ACLs: {exception}")
                exception = exception.format(exception=e)

        if exception:
            if exception is True:
                exception = ""
            return callback.error(exception)

        # Write object as soon as possible to release lock.
        return self._write(callback=callback)

    def update_after_move(
        self,
        verbose_level=2,
        callback: JobCallback=default_callback,
        **kwargs
        ):
        # Update index.
        self.update_index('unit', self.unit_uuid)
        # Update extensions.
        self.update_extensions("change_unit",
                            new_unit=self.unit,
                            verbose_level=verbose_level,
                            callback=callback)

    @object_lock(full_lock=True)
    def change_script(
        self,
        script_var: str,
        script_options_var: str,
        script: Union[str,None]=None,
        script_options: Union[List,None]=None,
        verify_acls: bool=True,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Change the given script and its options.

        The caller needs an ACL on us to change our scripts, but that says
        nothing about the script being pointed at. Assigning one makes it
        run in our context, so the script has to allow it (assign).
        """
        # Get current script and script options.
        cur_script = getattr(self, script_var)
        cur_script_opts = getattr(self, script_options_var)

        # If we got no script ask user and prefill current script.
        if script is None and cur_script:
            _script = backend.get_object(object_type="script", uuid=cur_script)
            if _script:
                script_cmdline = _script.name
                if cur_script_opts:
                    script_cmdline += " " + " ".join(cur_script_opts)
                new_script_cmdline = callback.ask(input_prefill=script_cmdline,
                                                    message="Script: ")
                script = new_script_cmdline.split(" ")[0]
                script_options = new_script_cmdline.split(" ")[1:]

        if script == "":
            script = None

        if script:
            # Check if script exists.
            result = backend.search(object_type="script",
                                    attribute="rel_path",
                                    value=script,
                                    return_type="instance",
                                    realm=self.realm,
                                    site=self.site)
            if not result:
                msg = _("Unknown script: {script}")
                msg = msg.format(script=script)
                return callback.error(msg)
            s = result[0]
            if verify_acls:
                if not s.verify_acl("assign"):
                    msg = denied_msg(s, "assign")
                    return callback.error(msg, exception=PermissionDenied)
            script = s.uuid

        # Set new script and options.
        setattr(self, script_var, script)
        setattr(self, script_options_var, script_options)

        self.update_index(script_var, script)

        return self._cache(callback=callback)

    def get_sign_data(self, callback: JobCallback=default_callback, **kwargs):
        """ Dummy method to get sign data from object. """
        return callback.error("Object not signable.")

    def get_sign_users(
        self,
        username: Union[str,None]=None,
        user_uuid: Union[str,None]=None,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """
        Get user instance(s) that signed this object. If 'username' is given
        only the instance of this user is returned if there is a valid signature
        from this user.
        """
        user_list = []
        if username or user_uuid:
            user = None
            if username:
                result = backend.search(attribute="name",
                                        value=username,
                                        object_type="user",
                                        return_type="instance",
                                        realm=config.realm)
                if not result:
                    msg = _("Unknown user: {username}")
                    msg = msg.format(username=username)
                    raise OTPmeException(msg)
                user = result[0]

            if user_uuid:
                user = backend.get_object(object_type="user", uuid=user_uuid)
                if not user:
                    msg = _("Cannot find user with UUID: {user_uuid}")
                    msg = msg.format(user_uuid=user_uuid)
                    raise OTPmeException(msg)

            if user:
                if user.uuid not in self.signatures \
                or len(self.signatures[user.uuid]) == 0:
                    msg = _("No signature found for user: {user_name}")
                    msg = msg.format(user_name=user.name)
                    raise OTPmeException(msg)
                user_list.append(user)
        else:
            for uuid in self.signatures:
                user = backend.get_object(object_type="user", uuid=uuid)
                if not user:
                    if verbose_level > 0:
                        msg = _("Found signature of orphan user: {uuid}")
                        msg = msg.format(uuid=uuid)
                        callback.send(msg)
                    continue
                # Skip orphan user entries in signatures dict.
                if len(self.signatures[uuid]) == 0:
                    continue
                user_list.append(user)
        return user_list

    def resolve_sign_tags(self, tags, _caller="API"):
        """ Tags from the command line, taken as add_signer takes them.

        An OID or <type>:<name> of an object of this site stands for that
        object and becomes <type>:<uuid>, the tag a signer asks for. One
        for an object that does not exist raises InvalidTag. Anything
        else stays as it is. Taken verbatim, "group:admins" made
        get_sign_info() fail (it wants a UUID there), and an OID gave a
        signature no signer would ever accept.

        Only for the command line: in code the tags already carry UUIDs
        (resign, add_token --sign), and those would be looked up as
        names.
        """
        if not tags or _caller != "CLIENT":
            return tags
        from otpme.lib.classes.signing import resolve_tags
        return resolve_tags(tags=tags, from_uuid=False)

    def get_default_sign_tags(self):
        """ Get default sign tags for this object. """
        # FIXME: which tags to add what do they mean????
        #       - user means, this token is allowed for user xy (prevent assigning token to an other user without new sig!!!)
        #       - options means, token is allowed to login with the given options only!!! (e.g. prevent interactive SSH login if command option is set!!!
        #       - type_tag means, this token is member of e.g. this role
        #       - role, group and accessgroup tags mean also token is member of them
        # Add default tags.
        default_tags = []
        # Realm of the object (e.g. role, script, etc.)
        realm_tag = f"realm:{self.realm_uuid}"
        default_tags.append(realm_tag)
        # Site of the object (e.g. role, script, etc.)
        site_tag = f"site:{self.site_uuid}"
        default_tags.append(site_tag)
        # Type of the object (e.g. token, script, etc.)
        type_tag = f"{self.type}:{self.uuid}"
        default_tags.append(type_tag)
        return default_tags

    @object_lock(full_lock=True)
    def resign(
        self,
        force: bool=False,
        stdin_pass: bool=False,
        run_policies: bool=False,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Resign all signatures of the current auth user.. """
        if not config.auth_token:
            msg = _("Not logged in.")
            raise NotLoggedIn(msg)

        msg = _("Renew all your signatures of {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()
        # Get current script signatures of the logged in user.
        auth_user_uuid = config.auth_token.owner_uuid
        script_signs = self.search_sign(user_uuid=auth_user_uuid,
                                        callback=callback,
                                        _caller=_caller)
        try:
            user_signs = script_signs[auth_user_uuid]
        except Exception:
            msg = _("No signatures found.")
            return callback.error(msg, exception=NoSignature)

        # Recreate each signature.
        for sign_id in user_signs:
            # Get signature object.
            signature = script_signs[auth_user_uuid][sign_id]
            # Add new signature. This will also revoke the old signature.
            # stdin_pass went nowhere, and the passphrase was asked for.
            resign_status = self.sign(tags=signature.tags,
                                    sign_ref=signature.sign_ref,
                                    stdin_pass=stdin_pass,
                                    callback=callback,
                                    force=True)
            if not resign_status:
                sign_info = signature.get_sign_info()
                if verbose_level > 0:
                    sign_info = pprint.pformat(sign_info)
                else:
                    sign_info = sign_info['sign_ref']
                msg = _("Failed to create signature: {sign_info}")
                msg = msg.format(sign_info=sign_info)
                callback.error(msg)

        return callback.ok()

    # Checked here and not only in add_sign(): that comes after the user
    # was asked to sign, and had typed the passphrase for nothing.
    @check_acls(['add:signature'])
    @object_lock(full_lock=True)
    def sign(
        self,
        tags: Union[List,None]=None,
        sign_ref: Union[str,None]=None,
        force: bool=False,
        stdin_pass: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Sign the given object. """
        from otpme.lib.classes.signing import OTPmeSignature

        signer = config.auth_user
        if not signer:
            msg = _("Not logged in.")
            raise NotLoggedIn(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("sign",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                #config.raise_exception()
                msg = str(e)
                return callback.error(msg)

        # Reload auth user (e.g. new keys).
        signer._load()

        try:
            tags = self.resolve_sign_tags(tags, _caller=_caller)
        except InvalidTag as e:
            return callback.error(str(e))

        # Make sure tags is a list.
        if not tags:
            tags = []

        # By default we use the object itself as sign reference
        # (e.g. the script).
        if not sign_ref:
            sign_ref = self.uuid

        # Add default object tags.
        sign_tags = list(tags)
        default_tags = self.get_default_sign_tags()
        for x in default_tags:
            if x in sign_tags:
                continue
            sign_tags.append(x)

        # Get sign data from object.
        sign_data = self.get_sign_data()

        # The signature object.
        sig = OTPmeSignature(signer_uuid=signer.uuid,
                            signer_oid=signer.oid.full_oid,
                            sign_obj=self.uuid,
                            sign_data=sign_data,
                            sign_ref=sign_ref,
                            tags=sign_tags)

        # The data to be signed by users private key.
        sign_template = sig.get_sign_template()
        # The sign info with OIDs instead of UUIDs.
        sign_info = sig.get_sign_info()
        # Build sign request.
        sign_request = {
                            'stdin_pass'    : stdin_pass,
                            'key_mode'      : signer.key_mode,
                            'sign_key_type' : signer.sign_key_type,
                            'sign_info'     : sign_info,
                            'sign_data'     : sign_template,
                        }
        # Request user (key script) to sign the data.
        signature = callback.sign(sign_request)

        if signature is False:
            return callback.abort()

        if not signature:
            msg = _("Got empty signature.")
            return callback.error(msg)

        # Add signature data.
        sig.add_sign(signature)

        # Verify signature.
        try:
            sig.verify(signer.sign_public_key, sign_data, tags=sign_tags)
        except VerificationFailed as e:
            msg, log_msg = _("Got invalid signature: {exception}", log=True)
            msg = msg.format(exception=e)
            log_msg = log_msg.format(exception=e)
            logger.warning(log_msg)
            return callback.error(msg)
        except Exception as e:
            config.raise_exception()
            msg, log_msg = _("Failed to verify signature: {exception}", log=True)
            msg = msg.format(exception=e)
            log_msg = log_msg.format(exception=e)
            logger.critical(log_msg)
            msg = _("Failed to verify signature")
            return callback.error(msg)

        # Add signature to object. No need to ask the user again, but an
        # existing valid signature must still be protected by force.
        status = self.add_sign(sig,
                            force=force,
                            ask_confirmation=False,
                            run_policies=run_policies,
                            callback=callback,
                            _caller=_caller)
        return status

    def load_sign(
        self,
        user_uuid: str,
        sign_id: str,
        ):
        """ Load signature object. """
        from otpme.lib.classes.signing import OTPmeSignature
        signature = self.signatures[user_uuid][sign_id]['signature']
        signature = OTPmeSignature(signature=signature)
        return signature

    def load_cli_signature(self, signature: str):
        """ Load and verify a signature as get_sign shows it. """
        from otpme.lib.classes.signing import OTPmeSignature
        # get_sign puts the UUID of the signer in front.
        if not signature.startswith("JSON{") and ":" in signature:
            signature = signature.split(":", 1)[1]
        sig = OTPmeSignature(signature=signature)
        signer = config.auth_user
        if sig.signer_uuid != signer.uuid:
            msg = _("Signature is not from user: {user_name}")
            msg = msg.format(user_name=signer.name)
            raise VerificationFailed(msg)
        if sig.sign_obj != self.uuid:
            msg = _("Signature is not for {object_type}: {object_name}")
            msg = msg.format(object_type=self.type, object_name=self.name)
            raise VerificationFailed(msg)
        # Reload auth user (e.g. new keys), as sign() does.
        signer._load()
        sign_data = self.get_sign_data()
        sig.verify(signer.sign_public_key, sign_data, tags=sig.tags)
        return sig

    @check_acls(acls=['add:signature'])
    @object_lock()
    @audit_log()
    @object_changelog("add signature")
    def add_sign(
        self,
        signature: object,
        force: bool=False,
        ask_confirmation: bool=True,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Add signature to object. """
        from otpme.lib.classes.signing import OTPmeSignature
        if not config.auth_token:
            return callback.error(_("Not logged in."))

        if not config.auth_user:
            return callback.error(_("Unable to find login user."))

        # From the command line the signature is a string, as get_sign
        # shows it. Only sign() verified a signature before it came here,
        # so check this one: it must be of the login user, for this object
        # and for its data as it is now.
        if isinstance(signature, str):
            try:
                signature = self.load_cli_signature(signature)
            except (VerificationFailed, SignatureRevoked) as e:
                msg = _("Got invalid signature: {exception}")
                msg = msg.format(exception=e)
                return callback.error(msg)
            except Exception as e:
                msg = _("Failed to load signature: {exception}")
                msg = msg.format(exception=e)
                return callback.error(msg)

        if not isinstance(signature, OTPmeSignature):
            msg = _("Invalid signature type: {signature_type}")
            msg = msg.format(signature_type=type(signature))
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("add_sign",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                #config.raise_exception()
                msg = str(e)
                return callback.error(msg)

        # Asked here and not in sign(): that one hands the signature over
        # to us, so this is the single place where a signature actually
        # lands on the object. But sign() asks us not to: the user already
        # requested the signature with the command itself.
        if ask_confirmation:
            msg = _("Add signature to {object_type} '{object_name}'?: ")
            msg = msg.format(object_type=self.type, object_name=self.name)
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()

        sign_id = signature.sign_id
        # The same signature again (e.g. from get_sign). With -f the auto
        # revoke below revoked it, and it was then added as a revoked one.
        try:
            old_signature = self.load_sign(config.auth_user.uuid, sign_id)
        except Exception:
            old_signature = None
        if old_signature is not None:
            if old_signature.get_sign_hash() == signature.get_sign_hash():
                msg = _("Signature already exists.")
                return callback.error(msg)
        # Check if a valid signature already exists (via sign ID).
        if not force:
            callback.disable()
            try:
                verify_status = self.verify_sign(username=config.auth_token.owner,
                                                sign_id=sign_id,
                                                verify_acls=False,
                                                callback=callback)
            except Exception:
                verify_status = False
            callback.enable()
            if verify_status:
                msg = _("A valid signature already exists. Use -f to override.")
                return callback.error(msg)
        # Try to delete/revoke old signature.
        if self.auto_revoke:
            if config.auth_user.uuid in self.signatures:
                if sign_id in self.signatures[config.auth_user.uuid]:
                    log_msg = _("Auto revoking of signatures enabled.", log=True)[1]
                    logger.debug(log_msg)
                    # Delete and revoke signature.
                    callback.disable()
                    try:
                        self.del_sign(user_uuid=config.auth_user.uuid,
                                        sign_id=sign_id,
                                        force=True,
                                        verify_acls=False,
                                        callback=callback)
                    except Exception as e:
                        config.raise_exception()
                        msg = _("Failed to revoke old signature: {exception}")
                        msg = msg.format(exception=e)
                        return callback.error(msg)
                    callback.enable()

        # Add new signature.
        try:
            user_signs = self.signatures[config.auth_user.uuid]
        except Exception:
            user_signs = {}

        signer_uuid = config.auth_user.uuid

        # Get signature as string.
        sign_string = signature.dumps()

        sign_entry = {
                    'signature' : sign_string,
                    'tags'      : signature.tags,
                    }
        user_signs[sign_id] = sign_entry
        self.signatures[signer_uuid] = user_signs
        # Update index.
        self.del_index('signature', signer_uuid)
        self.add_index('signature', signer_uuid)

        return self._cache(callback=callback)

    @check_acls(acls=['delete:signature'])
    @object_lock()
    @audit_log()
    @object_changelog("remove signature {username}")
    def del_sign(
        self,
        username: Union[str,None]=None,
        user_uuid: Union[str,None]=None,
        tags: Union[List,None]=None,
        sign_id: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Delete object signature. """
        if not self.signable:
            return callback.error(_("Object is not signable."))

        msg = _("Delete signature of {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("del_sign",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        try:
            tags = self.resolve_sign_tags(tags, _caller=_caller)
        except InvalidTag as e:
            return callback.error(str(e))

        # Make sure tags is a list.
        if tags is None:
            tags = []

        # Add default tags.
        sign_tags = list(tags)
        default_tags = self.get_default_sign_tags()
        for x in default_tags:
            if x in sign_tags:
                continue
            sign_tags.append(x)

        sign_tags.sort()

        if not sign_id:
            sign_id = stuff.gen_sha256(",".join(sign_tags))

        if username:
            result = backend.search(attribute="name",
                                        value=username,
                                        object_type="user",
                                        return_type="instance",
                                        realm=config.realm)
            if result:
                user = result[0]
            else:
                user = None
        elif user_uuid:
            user = backend.get_object(object_type="user", uuid=user_uuid)
        else:
            if not config.auth_token:
                return callback.error(_("Not logged in."))
            username = config.auth_user.name
            user = config.auth_user

        if not user:
            msg = _("Unable to find user: {username}")
            msg = msg.format(username=username)
            return callback.error(msg)

        try:
            user_signs = self.signatures[user.uuid]
        except Exception:
            user_signs = {}

        if not user_signs:
            msg = _("No signature found for user: {user_name}")
            msg = msg.format(user_name=user.name)
            return callback.error(msg)

        # Load signature.
        try:
            signature = self.load_sign(user.uuid, sign_id)
        except Exception:
            from otpme.lib.classes.signing import resolve_tags
            if sign_tags:
                tags_str = resolve_tags(sign_tags)
                msg = _("No signature with given tags found: {tags}")
                msg = msg.format(tags=','.join(tags_str))
            else:
                msg = _("No signature without tags found.")
            return callback.error(msg)

        # Revoke signature.
        try:
            signature.revoke()
        except Exception as e:
            config.raise_exception()
            msg = _("Failed to revoke signature: {exception}")
            msg = msg.format(exception=e)
            return callback.error(msg)

        # Remove signature from object.
        user_signs.pop(sign_id)
        # Remove user from self.signatures dict if no more signature exist.
        if not user_signs:
            self.signatures.pop(user.uuid)
            # Update index.
            self.del_index('signature', user.uuid)

        return self._cache(callback=callback)

    @object_lock()
    def verify_sign(
        self,
        signature: Union[str,None]=None,
        sign_id: Union[str,None]=None,
        username: Union[str,None]=None,
        user_uuid: Union[str,None]=None,
        tags: Union[List,str,None]=None,
        verify_acls: bool=True,
        verbose_level: int=1,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Verify object signature(s). """
        from otpme.lib.classes.signing import resolve_tags
        if verify_acls:
            # Everyone who is allowed to view the object is also allowed to
            # view its signatures. So it does not make sense to deny a user
            # with view:object permission to verify its signatures. But the
            # other way around it may be useful to allow one to verify object
            # signatures without the permission to view the object.
            if not self.verify_acl("verify_signature"):
                msg = denied_msg(self, "verify_signature")
                return callback.error(msg, exception=PermissionDenied)

        if tags:
            # We may get tags as comma separated list from command line.
            if isinstance(tags, str):
                tags = tags.split(",")

        try:
            tags = self.resolve_sign_tags(tags, _caller=_caller)
        except InvalidTag as e:
            return callback.error(str(e))

        # Get list with users signed this object.
        try:
            user_list = self.get_sign_users(username=username,
                                            user_uuid=user_uuid,
                                            callback=callback)
        except Exception as e:
            msg = str(e)
            return callback.error(msg)

        if not user_list:
            msg = _("No signature exists for this object.")
            return callback.error(msg)

        if sign_id:
            found_valid_sign_id = False

        # Make sure tags is a list.
        if tags is None:
            tags = []

        # Add default object tags.
        check_tags = list(tags)
        default_tags = self.get_default_sign_tags()
        for x in default_tags:
            if x in check_tags:
                continue
            check_tags.append(x)

        if check_tags:
            found_valid_sign_tags = False

        verify_status = False
        for user in user_list:
            for x_id in self.signatures[user.uuid]:
                # If we got a signature object use it.
                if signature:
                    # No need to check if signer UUID does not match.
                    if user.uuid != signature.signer_uuid:
                        continue
                    # No need to check if sign ID does not match.
                    if x_id != signature.sign_id:
                        continue
                    _sig = signature
                else:
                    # Load signature.
                    _sig = self.load_sign(user.uuid, x_id)
                # If we got a sign_id check only signatures with the right ID.
                if sign_id:
                    if _sig.sign_id == sign_id:
                        found_valid_sign_id = True
                    else:
                        continue
                # If we got tags we have to check if the current signature
                # includes all the requested tags.
                if check_tags:
                    tag_missing = False
                    for x in check_tags:
                        if x not in _sig.tags:
                            tag_missing = True
                            break
                    if tag_missing:
                        continue
                    found_valid_sign_tags = True

                sign_info = _sig.get_sign_info()
                sign_info = pprint.pformat(sign_info)
                # Verify if signature.
                sign_data = self.get_sign_data()
                try:
                    _sig.verify(public_key=user.sign_public_key,
                                sign_data=sign_data,
                                tags=check_tags)
                    # One valid signature is enough. A signature that
                    # fails below no longer takes it back: the result
                    # was that of whichever signature came last.
                    verify_status = True
                except VerificationFailed as e:
                    msg = _("{user_name}: signature verification failed: {sign_info}: {e}")
                    msg = msg.format(user_name=user.name, sign_info=sign_info, e=e)
                    callback.error(msg)
                    continue
                except InvalidPublicKey:
                    msg = _("{user_name}: Unable to load public key.")
                    msg = msg.format(user_name=user.name)
                    callback.send(msg)
                    continue
                except SignatureRevoked:
                    msg = _("{user_name}: Signature revoked ({sign_info})")
                    msg = msg.format(user_name=user.name, sign_info=sign_info)
                    callback.send(msg)
                    continue
                except FaultySignature:
                    msg = _("{user_name}: Faulty signature ({sign_info})")
                    msg = msg.format(user_name=user.name, sign_info=sign_info)
                    callback.send(msg)
                    continue
                except Exception:
                    #config.raise_exception()
                    msg = _("{user_name}: Invalid signature ({sign_info})")
                    msg = msg.format(user_name=user.name, sign_info=sign_info)
                    callback.send(msg)
                    continue

                msg = _("{user_name}: Signature OK ({sign_info})")
                msg = msg.format(user_name=user.name, sign_info=sign_info)
                callback.send(msg)

        msg = ""
        if sign_id and not found_valid_sign_id:
            verify_status = False
            msg = _("No signature found with ID: {sign_id}")
            msg = msg.format(sign_id=sign_id)

        if tags and not found_valid_sign_tags:
            verify_status = False
            tags_str = resolve_tags(tags)
            tags_str = ",".join(tags_str)
            msg = _("No signature found with tags: {tags_str}")
            msg = msg.format(tags_str=tags_str)

        if verify_status:
            return callback.ok()

        # No signature matched, e.g. none with the default tags of this
        # object. That ended with an empty message.
        if not msg:
            msg = _("No valid signature found.")
        return callback.error(msg)

    # NOTE: No need to check ACLs for this method. Any user needs access
    #       to signatures, at least to verify them on key script execution.
    def get_sign(
        self,
        username: Union[str,None]=None,
        user_uuid: Union[str,None]=None,
        tags: Union[List,None]=None,
        verbose_level: int=0,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Return object signature(s). """
        try:
            user_list = self.get_sign_users(username=username,
                                            user_uuid=user_uuid,
                                            callback=callback)
        except Exception as e:
            msg = str(e)
            return callback.error(msg)

        try:
            tags = self.resolve_sign_tags(tags, _caller=_caller)
        except InvalidTag as e:
            return callback.error(str(e))

        # With tags we can search by sign ID. It is made of all tags of
        # the signature, the default tags of the object among them, as
        # in sign() and del_sign(). Made of the given tags alone it
        # matched no signature, and without a user the tags were not
        # looked at at all.
        if tags:
            sign_tags = list(tags)
            for x in self.get_default_sign_tags():
                if x in sign_tags:
                    continue
                sign_tags.append(x)
            sign_tags.sort()
            sign_id = stuff.gen_sha256(",".join(sign_tags))
        else:
            sign_id = None

        if _caller == "CLIENT":
            result = []
        else:
            result = {}

        for user in user_list:
            try:
                user_signs = self.signatures[user.uuid].copy()
            except Exception:
                continue

            if sign_id:
                if sign_id not in user_signs:
                    continue
                if _caller == "CLIENT":
                    signature = f"{user.uuid}:{user_signs[sign_id]['signature']}"
                    result.append(signature)
                else:
                    signature = { sign_id : user_signs[sign_id] }
                    result[user.uuid] = signature
            else:
                for x_id in user_signs:
                    if _caller == "CLIENT":
                        signature = f"{user.uuid}:{user_signs[x_id]['signature']}"
                        result.append(signature)
                    else:
                        if user.uuid not in result:
                            result[user.uuid] = {}
                        result[user.uuid][x_id] = user_signs[x_id]

        if _caller == "CLIENT":
            if not result:
                if tags:
                    msg = _("No signature found with tags: {tags}")
                    msg = msg.format(tags=','.join(tags))
                else:
                    msg = _("No signature found.")
                return callback.error(msg)
            result = "\n".join(result)

        return callback.ok(result, return_value=True)

    def search_sign(
        self,
        username: Union[str,None]=None,
        user_uuid: Union[str,None]=None,
        tags: Union[List,None]=None,
        sign_object: Union[str,None]=None,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Search signature by attr/value. """
        result = {}
        for signer_uuid in self.signatures:
            if username:
                user_oid = backend.get_oid(object_type="user",
                                            uuid=signer_uuid,
                                            instance=True)
                if user_oid.name != username:
                    continue
            if user_uuid:
                if signer_uuid != user_uuid:
                    continue
            user_signatures = self.signatures[signer_uuid]
            for sign_id in user_signatures:
                signature = self.load_sign(signer_uuid, sign_id)
                if signer_uuid not in result:
                    result[signer_uuid] = {}
                if sign_object is not None:
                    if sign_object != signature.sign_ref:
                        continue

                if tags is not None:
                    found_sig = False
                    sign_tags = user_signatures[sign_id]['tags']
                    for tag in tags:
                        if tag in sign_tags:
                            found_sig = True
                        else:
                            found_sig = False
                            break
                    if not found_sig:
                        continue
                result[signer_uuid][sign_id] = signature
        return result

    @check_acls(acls=['edit:description'])
    @object_lock()
    @audit_log()
    @object_changelog("change description")
    def change_description(
        self,
        description: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        verbose_level: int=0,
        _caller: str="API",
        **kwargs,
        ):
        """ Change object description. """
        msg = _("Change description of {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_description",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        # Check if we got description as argument.
        if description is None:
            description = callback.ask(input_prefill=self.description,
                                        message="New description: ")
        description = str(description)
        error = self._check_max_text_len("max_description_len",
                                        _("Description"), description,
                                        callback=callback)
        if error is not None:
            return error
        self.description = description

        # Update extensions.
        self.update_extensions("change_description",
                            verbose_level=verbose_level,
                            callback=callback)

        self.update_index('description', self.description)

        return self._cache(callback=callback)

    @check_acls(acls=['edit:info'])
    @object_lock()
    @audit_log()
    @object_changelog("change info")
    def change_info(
        self,
        info: Union[str,None]=None,
        purpose: str=DEFAULT_PURPOSE,
        language: str=DEFAULT_INFO_LANGUAGE,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        verbose_level: int=0,
        _caller: str="API",
        **kwargs,
        ):
        """ Change object info, the text of <purpose> in <language> (see
        info_purposes.py). Without either the administrator's own note,
        see DEFAULT_INFO_LANGUAGE. """
        if not purpose:
            purpose = DEFAULT_PURPOSE
        if not language:
            language = DEFAULT_INFO_LANGUAGE
        try:
            info_purposes.check_purpose(purpose, language,
                                        self.type, self.name)
        except OTPmeException as e:
            return callback.error(str(e))
        info_key = info_purposes.get_key(purpose, language)

        msg = _("Change info of {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_info",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        try:
            cur_info = self.info[info_key]
        except Exception:
            cur_info = ""

        # Check if we got info as argument.
        if info is None:
            info = callback.ask(input_prefill=cur_info, message="New info: ")

        info = str(info)
        error = self._check_max_text_len("max_info_len", _("Info"), info,
                                        callback=callback)
        if error is not None:
            return error
        # A placeholder nobody fills in would only show when somebody
        # needs the text.
        try:
            info_purposes.check_text(purpose, info)
        except OTPmeException as e:
            return callback.error(str(e))
        self.info[info_key] = info
        self.update_info_index()

        # Update extensions.
        self.update_extensions("change_info",
                            verbose_level=verbose_level,
                            callback=callback)

        return self._cache(callback=callback)

    @check_acls(acls=['view:info'])
    @object_lock()
    @audit_log()
    def dump_info(
        self,
        purpose: str=DEFAULT_PURPOSE,
        language: str=DEFAULT_INFO_LANGUAGE,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        verbose_level: int=0,
        _caller: str="API",
        **kwargs,
        ):
        """ Dump object info, the text of <purpose> in <language>.
        Without either the administrator's own note, see
        DEFAULT_INFO_LANGUAGE. """
        if not purpose:
            purpose = DEFAULT_PURPOSE
        if not language:
            language = DEFAULT_INFO_LANGUAGE
        try:
            info_purposes.check_purpose(purpose, language,
                                        self.type, self.name)
        except OTPmeException as e:
            return callback.error(str(e))
        info_key = info_purposes.get_key(purpose, language)
        try:
            info = self.info[info_key]
        except Exception:
            info = ""
        return callback.ok(info)

    def update_info_index(self):
        """ Index the purposes the info has a text for, see
        info_purposes.get_index_values(). """
        index_attribute = info_purposes.INDEX_ATTRIBUTE
        self.del_index(index_attribute)
        for purpose in info_purposes.get_index_values(self.info):
            self.add_index(index_attribute, purpose)

    def upgrade_info_config(self, object_config):
        """ The config version that brought the purposes of the info.

        For the upgrade_to_<n>() of each object type, see
        info_purposes.upgrade_info(): the recovery mail and the terms of
        use go to their purposes, and the purposes go into the INDEX of
        the config, as set_config_index() does.
        """
        info = self.get_config_info(object_config)
        upgraded = info_purposes.upgrade_info(info, self.type, self.name)
        if upgraded != info:
            object_config['INFO'] = upgraded
        self.set_config_info_index(object_config, upgraded)

    def downgrade_info_config(self, object_config):
        """ The other way of upgrade_info_config(), for a peer of the
        version before. """
        info = self.get_config_info(object_config)
        downgraded = info_purposes.downgrade_info(info, self.type, self.name)
        if downgraded != info:
            object_config['INFO'] = downgraded
        try:
            index = object_config['INDEX']
        except KeyError:
            return
        if not index or info_purposes.INDEX_ATTRIBUTE not in index:
            return
        index = dict(index)
        index.pop(info_purposes.INDEX_ATTRIBUTE)
        object_config['INDEX'] = index

    def get_config_info(self, object_config):
        """ The info of a config as a dict, read as _load() reads it. """
        try:
            stored = object_config['INFO']
        except KeyError:
            return {}
        if not stored:
            return {}
        if isinstance(stored, dict):
            return dict(stored)
        value = ObjectConfig(object_id=self.oid,
                            object_config={'INFO': stored},
                            encrypted=False).get('INFO', no_headers=True)
        try:
            value = json.decode(value)
        except OTPmeTypeError:
            pass
        if not isinstance(value, dict):
            return {}
        return value

    def set_config_info_index(self, object_config, info):
        """ Index the purposes of <info> in a config. """
        try:
            index = object_config['INDEX']
        except KeyError:
            index = None
        index = dict(index or {})
        index.pop(info_purposes.INDEX_ATTRIBUTE, None)
        values = info_purposes.get_index_values(info)
        if values:
            index[info_purposes.INDEX_ATTRIBUTE] = values
        object_config['INDEX'] = index

    @check_acls(acls=['view:info'])
    @object_lock()
    @audit_log()
    def show_info(
        self,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        verbose_level: int=0,
        _caller: str="API",
        **kwargs,
        ):
        """ The purposes and languages the object has an info for, each
        with the first line of its text. The default purpose comes
        first, and in it the administrator's own note (see
        DEFAULT_INFO_LANGUAGE), as "-". An empty text is no info, as for
        dump_info. """
        purposes = info_purposes.get_index_values(self.info)
        if DEFAULT_PURPOSE in purposes:
            purposes.remove(DEFAULT_PURPOSE)
            purposes.insert(0, DEFAULT_PURPOSE)
        lines = []
        for purpose in purposes:
            texts = info_purposes.get_texts(self.info, purpose)
            languages = {}
            for x_language, x_text in texts.items():
                if not x_text or not str(x_text).strip():
                    continue
                languages[x_language] = str(x_text).strip().split("\n")[0]
            if DEFAULT_INFO_LANGUAGE in languages:
                first_line = languages.pop(DEFAULT_INFO_LANGUAGE)
                lines.append(f"{purpose}\t-\t{first_line}")
            for x_language in sorted(languages):
                lines.append(f"{purpose}\t{x_language}\t{languages[x_language]}")
        if not lines:
            msg = _("No info set for {object_type} '{object_name}'.")
            msg = msg.format(object_type=self.type, object_name=self.name)
            return callback.ok(msg)
        return callback.ok("\n".join(lines))

    @object_lock()
    def add_default_policies(self, callback: JobCallback=default_callback):
        """ Add default policies to object. """
        # Sites do not inherit policies.
        if self.type == "site":
            return callback.ok()
        # Inherit policicies based on DefaultPolicies().
        if self.type == "unit":
            if self.unit_uuid:
                parent_type = "unit"
                parent_uuid = self.unit_uuid
            else:
                parent_type = "site"
                parent_uuid = self.site_uuid
        elif self.type == "token":
            # Our parent object is the token owner which may already be locked
            # if this is a token add/del. So we have to acquire no lock.
            token_owner = backend.get_object(object_type="user",
                                            uuid=self.owner_uuid)
            parent_type = "unit"
            parent_uuid = token_owner.unit_uuid
        else:
            parent_type = "unit"
            parent_uuid = self.unit_uuid

        if not parent_uuid:
            return callback.ok()

        parent = backend.get_object(uuid=parent_uuid,
                                object_type=parent_type)
        policies = parent.get_policies(policy_type="defaultpolicies",
                                        return_type="instance")
        for policy in policies:
            if self.type not in policy.default_policies:
                continue
            for x in policy.default_policies[self.type]:
                x_policy = backend.get_object(uuid=x, object_type="policy")
                if x_policy.uuid in self.policies:
                    continue
                add_status = self.add_policy(x_policy.name,
                                            force=True,
                                            verify_acls=False,
                                            check_permissions=False,
                                            callback=callback)
                # A failed policy assignment must not pass silently. The
                # object would else end up without the policy (e.g. a user
                # without the token ACLs policy).
                if not add_status:
                    msg = _("Failed to add default policy '{policy_name}' to {object_type} '{object_name}'.")
                    msg = msg.format(policy_name=x_policy.name,
                                    object_type=self.type,
                                    object_name=self.name)
                    return callback.error(msg)
        return self._cache(callback=callback)

    def _run_parent_object_policies(
        self,
        policy_hook: str,
        parent_object: Union[OTPmeBaseObject,None]=None,
        child_object: Union[OTPmeBaseObject,None]=None,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Run parent object policies (e.g. AuthOnAction()). """
        # Get parent object to check ACLs and run policies.
        if not parent_object:
            parent_object = self.get_parent_object()
        if not parent_object:
            msg = _("Cannot run policies without parent object: {object_oid}")
            msg = msg.format(object_oid=self.oid)
            return callback.error(msg)
        # Run policies for the given hook. Policy exceptions handling in calling
        # method!
        parent_object.run_policies(policy_hook,
                                child_object=child_object,
                                callback=callback,
                                _caller=_caller,
                                **kwargs)

    def _name_in_use(self, object_id: oid.OTPmeOid) -> bool:
        """ Is the name of object_id taken where it has to be unique? """
        if backend.object_exists(object_id):
            return True
        # The file of an object lies in its unit, so object_exists() only
        # looks there. Where the read OID names no unit (e.g.
        # role|realm/site/name), the name has to be unique in the site,
        # or in the realm where it names no site either (e.g.
        # device|realm/name). Else the read OID
        # gives two objects, and a lookup by name takes either one.
        read_schema = oid.read_oid_schema.get(self.type)
        if not read_schema:
            return False
        if "unit" in read_schema or "user" in read_schema:
            return False
        site = None
        if "site" in read_schema:
            site = object_id.site
        result = backend.search(object_type=self.type,
                                attribute="name",
                                value=object_id.name,
                                realm=object_id.realm,
                                site=site,
                                return_type="uuid")
        for x in result:
            if x != self.uuid:
                return True
        return False

    def _prepare_add(
        self,
        uuid: Union[str,None]=None,
        handle_uuid: bool=True,
        add_acl: Union[str,None]=None,
        verify_acls: bool=True,
        need_exact_acl: bool=False,
        check_exists: bool=True,
        policy_hook: Union[str,None]=None,
        run_policies: bool=True,
        template: Union[OTPmeBaseObject,None]=None,
        callback: JobCallback=default_callback,
        verbose_level: int=0,
        _caller: str="API",
        **kwargs,
        ):
        """ Will do some basic stuff like lock the object, verify ACLs etc. """
        if check_exists:
            if self._name_in_use(self.oid):
                msg = _("{object_type} already exists.")
                msg = msg.format(object_type=f"{self.type[0].upper()}{self.type[1:]}")
                return callback.error(msg)

        # Get parent object to check ACLs and run policies.
        parent_object = self.get_parent_object()

        if verify_acls:
            if not parent_object:
                msg = _("Cannot verify ACLs without parent object: {object_oid}")
                msg = msg.format(object_oid=self.oid)
                return callback.error(msg)
            if add_acl is None:
                add_acl = f"add:{self.type}"
            if not parent_object.verify_acl(add_acl,
                        need_exact_acl=need_exact_acl):
                sub_type = self.get_sub_type()
                if not sub_type:
                    msg = denied_msg(parent_object, add_acl)
                    return callback.error(msg, exception=PermissionDenied)
                sub_type_acl = f"add:{self.type}:{sub_type}"
                if not parent_object.verify_acl(sub_type_acl,
                                need_exact_acl=need_exact_acl):
                    msg = denied_msg(parent_object, [add_acl, sub_type_acl])
                    return callback.error(msg, exception=PermissionDenied)

        msg = _("Adding {object_type}: {object_name}")
        msg = msg.format(object_type=self.type, object_name=self.name)
        callback.send(msg)

        if handle_uuid:
            if self.uuid is None:
                if uuid:
                    if not config.no_backend_writes:
                        for t in config.tree_object_types:
                            x = backend.get_object(object_type=t, uuid=uuid)
                            if x:
                                msg = _("UUID conflict: {self_oid} <> {other_oid}")
                                msg = msg.format(self_oid=self.oid, other_oid=x.oid)
                                return callback.error(msg)
                    self.uuid = uuid
                else:
                    self.uuid = stuff.gen_uuid()

        # Add policies from template.
        if template:
            for x in template.get_policies(include_disabled=True):
                policy = backend.get_object(object_type="policy",
                                            uuid=x)
                if x in self.policies:
                    self.remove_policy(policy_name=policy.name,
                                        force=True,
                                        verify_acls=False,
                                        callback=callback)
                    continue
                msg = _("Adding policy: {policy_name}")
                msg = msg.format(policy_name=policy.name)
                callback.send(msg)
                self.add_policy(policy_name=policy.name,
                                force=True,
                                verify_acls=False,
                                check_permissions=not policy.admin_only,
                                callback=callback)

        # We have to run unit policies before adding an object e.g. to reauth.
        if run_policies:
            if policy_hook is None:
                policy_hook = f"prepare_add_{self.type}"
            try:
                self._run_parent_object_policies(policy_hook,
                                                parent_object=parent_object,
                                                child_object=self,
                                                callback=callback,
                                                _caller=_caller)
            except PolicyException as e:
                msg = str(e)
                return callback.error(msg)
            except Exception as e:
                config.raise_exception()
                msg = str(e)
                return callback.error(msg)

        # Make sure object is updated in modified objects (e.g. transaction).
        # We need a object UUID for this!!
        self._cache(callback=callback)

        return callback.ok()

    @object_lock(full_lock=True)
    @load_object(force=False)
    def add(
        self,
        creator: Union[str,None]=None,
        resolver: Union[str,None]=None,
        extensions: Union[List,None]=None,
        enabled: bool=True,
        default_attributes: Union[dict,None]=None,
        inherit_acls: bool=True,
        template: Union[OTPmeBaseObject,None]=None,
        template_object: bool=False,
        ignore_missing_attributes: Union[List,None]=None,
        verbose_level: int=0,
        verify_acls: bool=True,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Should be called from child class to add default extensions etc. """
        # Enforce the configurable per-object-type max name length (add
        # only, never on load, so tightening the limit later cannot break
        # loading of existing objects).
        name_len_error = self._check_max_name_len(self.name, callback=callback)
        if name_len_error is not None:
            return name_len_error
        # The resolver this object was added by.
        if extensions is None:
            extensions = []
        if default_attributes is None:
            default_attributes = {}
        if ignore_missing_attributes is None:
            ignore_missing_attributes = []
        if resolver is not None:
            self.set_resolver(resolver)

        if creator is not None:
            self.creator = creator
        elif config.auth_token:
            # Use user UUID as creator instead of token UUID because token may
            # be deleted etc.
            self.creator = config.auth_token.owner_uuid
        else:
            if config.realm_init:
                self.creator = config.realm_uuid
                self.creator_cache = "Created on realm init."
            elif config.site_init:
                self.creator = config.site_uuid
                self.creator_cache = "Created on site init."
            elif config.use_api:
                self.creator_cache = "Created in API mode."

        if self.creator and not self.creator_cache:
            if not stuff.is_uuid(self.creator):
                msg = _("Creator must be a UUID.")
                raise OTPmeException(msg)
            for x in config.tree_object_types:
                creator_oid = backend.get_oid(object_type=x,
                                            uuid=self.creator,
                                            full=False)
                if creator_oid:
                    break
            self.creator_cache = creator_oid

        # Check if object is a internal user.
        internal_user = False
        if self.type == "user":
            internal_users = config.get_internal_objects("user")
            if self.name in internal_users:
                internal_user = True

        # Update index.
        self.add_index("template", self.template_object)
        if self.unit_uuid is not None:
            self.update_index('unit', self.unit_uuid)
        self.update_index('acl_inheritance_enabled',
                        self.acl_inheritance_enabled)

        # For internal users (e.g. TOKENSTORE) we are done here.
        if internal_user:
            # Call base class add method.
            return super().add(verbose_level=verbose_level,
                                verify_acls=verify_acls,
                                callback=callback,
                                **kwargs)
        # Extensions to add.
        try:
            add_extensions = config.default_extensions[self.type]
        except Exception:
            add_extensions = []

        # Add extensions from template.
        if template:
            for x in template.extensions:
                if x in add_extensions:
                    continue
                add_extensions.append(x)

        # Merge extensions.
        for x in extensions:
            if x in add_extensions:
                continue
            add_extensions.append(x)

        # Actually add extensions to object.
        for e in add_extensions:
            if e in self.extensions:
                continue
            if verbose_level > 0:
                msg = _("Adding default extension: {extension}")
                msg = msg.format(extension=e)
                callback.send(msg)
            try:
                e_default_attributes = default_attributes[e]
            except Exception:
                e_default_attributes = {}
            try:
                self.add_extension(extension=e,
                                default_attributes=e_default_attributes,
                                ignore_missing_attributes=ignore_missing_attributes,
                                force=True,
                                verify_acls=False,
                                callback=callback,
                                verbose_level=verbose_level)
            except Exception as e:
                return callback.error(str(e))

        if template:
            self.take_over_ldif(template,
                            ignore_missing_attributes=ignore_missing_attributes,
                            verify_acls=False,
                            callback=callback)

        # Add default policies.
        if not self.add_default_policies(callback=callback):
            msg = _("Unable to add default policies to {object_type} '{object_name}'.")
            msg = msg.format(object_type=self.type, object_name=self.name)
            return callback.error(msg)

        # Inherit ACLs. Use force because on object add all objects will
        # inherit ACLs.
        if inherit_acls:
            try:
                inherit_status = self.inherit_acls(force=True,
                                                verify_acls=False,
                                                verbose_level=verbose_level,
                                                callback=callback)
                inherit_error = ""
            except Exception as e:
                config.raise_exception()
                inherit_status = False
                inherit_error = _("WARNING: Unable to inherit ACLs from parent object: {e}")
                inherit_error = inherit_error.format(e=e)
            if not inherit_status:
                return callback.error(inherit_error)

        # Call base class add method. It does not write: that is done
        # below, with the enabled status, and until then nobody looks.
        kwargs.pop("write", None)
        add_result = super().add(verbose_level=verbose_level,
                                                    callback=callback,
                                                    write=False,
                                                    **kwargs)
        # FIXME: post add policies are run by run_pre_post_add_policies() decorator.
        #if run_policies:
        #    self._run_post_add_policies(callback=callback, _caller=_caller,
        #                                verbose_level=verbose_level)
        # Set enabled status.
        if enabled and not internal_user:
            self.enable(force=True,
                    run_policies=False,
                    verify_acls=False,
                    callback=callback)
            #self.enabled = enabled
            #self.update_index('enabled', self.enabled)

        # Handle object creation by template.
        if template:
            # Set ACL inheritance.
            if template.acl_inheritance_enabled:
                if not self.acl_inheritance_enabled:
                    self.enable_acl_inheritance(force=True, callback=callback)
            else:
                if self.acl_inheritance_enabled:
                    self.disable_acl_inheritance(force=True, callback=callback)
            # FIXME: Where to get ACLs from????
            ## Add ACLs from template.
            #for x in template.acls:
            #    if x in self.acls:
            #        continue
            #    self.acls.append(x)

        # Write object.
        self._write(callback=callback)

        return add_result

    def _run_pre_add_policies(
        self,
        callback: JobCallback=default_callback,
        verbose_level: int=0,
        _caller: str="API",
        **kwargs,
        ):
        """ Run pre add policies (e.g. objecttemplates). """
        parent_object = self.get_parent_object()
        if not parent_object:
            return
        policy_hook = f"pre_add_{self.type}"
        self._run_parent_object_policies(policy_hook,
                                        parent_object=parent_object,
                                        child_object=self,
                                        callback=callback,
                                        _caller=_caller,
                                        **kwargs)

    def _run_post_add_policies(
        self,
        callback: JobCallback=default_callback,
        verbose_level: int=0,
        _caller: str="API",
        **kwargs,
        ):
        """ Run post add policies (e.g defaultgroups). """
        # We have to run unit policies before adding an object e.g. to reauth.
        parent_object = self.get_parent_object()
        if not parent_object:
            return
        policy_hook = f"post_add_{self.type}"
        self._run_parent_object_policies(policy_hook,
                                        parent_object=parent_object,
                                        child_object=self,
                                        callback=callback,
                                        _caller=_caller,
                                        **kwargs)

    @check_acls(acls=['rename:object'])
    @object_lock(recursive=True, full_lock=True)
    @backend.transaction
    @audit_log()
    def _rename(
        self,
        new_oid: oid.OTPmeOid,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Rename object. """
        lock_caller = "_rename"
        if not self._object_lock:
            msg = "Cannot rename without object lock."
            raise OTPmeException(msg)
        if self._object_lock.outdated:
            msg = _("Cannot rename object with expired lock: {obj}")
            msg = msg.format(obj=self)
            return callback.error(msg)

        if self.name == new_oid.name:
            msg = _("New name matches current name: {new_name}")
            msg = msg.format(new_name=new_oid.name)
            return callback.error(msg)

        # Enforce the configurable per-object-type max name length.
        name_len_error = self._check_max_name_len(new_oid.name, callback=callback)
        if name_len_error is not None:
            return name_len_error

        if self._name_in_use(new_oid):
            msg = _("Cannot rename. {object_type} '{new_name}' exists.")
            msg = msg.format(object_type=f"{self.type[0].upper()}{self.type[1:]}", new_name=new_oid.name)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("rename",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        try:
            backend.rename_object(object_id=self.oid,
                                new_object_id=new_oid,
                                cluster=True,
                                no_transaction=self.no_transaction)
        except Exception as e:
            config.raise_exception()
            msg = _("Error renaming {object_type} '{new_name}': {exception}")
            msg = msg.format(object_type=self.type, new_name=new_oid.name, exception=e)
            return callback.error(msg)

        # Remember old name to update extensions.
        old_name = self.name

        # Set new object ID.
        self.set_oid(new_oid=new_oid,
                    switch_lock=True,
                    lock_caller=lock_caller)
        # Set new name etc.
        self.realm = new_oid.realm
        self.site = new_oid.site
        self.unit = new_oid.unit
        self.name = new_oid.name
        self.path = new_oid.path
        self.rel_path = new_oid.rel_path
        # Set new path.
        self.set_path()

        # Update extensions.
        self.update_extensions("rename",
                            old_name=old_name,
                            new_name=new_oid.name,
                            verbose_level=verbose_level,
                            callback=callback)

        # Update object config.
        self.update_object_config()

        self._write(callback=callback)

        return self._cache(callback=callback)

    def take_over_ldif(
        self,
        source: OTPmeBaseObject,
        ignore_missing_attributes: Union[List,None]=None,
        verify_acls: bool=True,
        callback: JobCallback=default_callback,
        ):
        """ Take the object classes and attributes of source over.

        For an object made from a template, and for the unit a move
        makes. The extensions have to be there already. An attribute
        whose value source made up itself (e.g. from its name) is not
        taken but made up again here.
        """
        if ignore_missing_attributes is None:
            ignore_missing_attributes = []
        # Add object classes.
        ocs = self.get_object_classes()
        for x in source.get_object_classes():
            if x in ocs:
                continue
            self.add_object_class(x, force=True)

        # Add attributes.
        for ext in source.extensions:
            x_attrs = self.get_extension_attributes(ext)
            for attr in source.get_extension_attributes(ext):
                x_vals = source.get_extension_attribute(ext, attr)
                x_auto_val = source.get_extension_attribute(extension=ext,
                                                            attribute=attr,
                                                            auto_value=True,
                                                            callback=default_callback)
                for x in x_vals:
                    if x not in x_auto_val:
                        self.add_attribute(attribute=attr,
                                            value=x,
                                            force=True,
                                            ignore_ro=True,
                                            ignore_missing_attributes=ignore_missing_attributes,
                                            verify_acls=verify_acls,
                                            callback=callback)
                        continue
                    if attr in x_attrs:
                        continue
                    self.add_attribute(attribute=attr,
                                    force=True,
                                    ignore_ro=True,
                                    ignore_missing_attributes=ignore_missing_attributes,
                                    verify_acls=verify_acls,
                                    callback=callback)

    def add_to_trash(
        self,
        deleted_by: Union[str,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Put a copy of us into the trash. False if that failed: the
        error was sent already, and the caller must not delete us. """
        if deleted_by is None:
            if config.auth_token:
                deleted_by = f"token:{config.auth_token.rel_path}"
            else:
                deleted_by = "API"
        return trash.add(self.oid, deleted_by, callback=callback)

    @object_lock(full_lock=True)
    @backend.transaction
    def delete(
        self,
        force: bool=False,
        run_policies: bool=True,
        add_to_trash: bool=True,
        deleted_by: Union[str,None]=None,
        verbose_level: int=0,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Delete object from backend. """
        if not self._object_lock:
            msg = "Cannot delete without object lock."
            raise OTPmeException(msg)
        if self._object_lock.outdated:
            msg = _("Cannot delete object with expired lock: {obj}")
            msg = msg.format(obj=self)
            return callback.error(msg)

        # Before the trash: it would keep an object that stays.
        self.check_maintenance()

        # Not without the copy: the object would be gone for good, and
        # the trash had said nothing but an error line.
        if add_to_trash:
            if self.add_to_trash(deleted_by=deleted_by,
                                callback=callback) is False:
                return callback.error()

        # Make sure all signatures are revoked before deleting the object.
        if self.auto_revoke and len(self.signatures) > 0:
            log_msg = _("Auto revoking of signatures enabled.", log=True)[1]
            logger.debug(log_msg)
            # Part of the delete, which was checked and ran its policies:
            # no ACLs and no policies of del_sign() here. Who may delete
            # the object but not delete:signature got PermissionDenied,
            # raised as the callback was off, and the error below raised
            # again as it still was: the delete stopped, after the trash.
            for user_uuid in dict(self.signatures):
                for sign_id in dict(self.signatures[user_uuid]):
                    callback.disable()
                    try:
                        self.del_sign(user_uuid=user_uuid,
                                        sign_id=sign_id,
                                        force=True,
                                        verify_acls=False,
                                        run_policies=False,
                                        callback=callback)
                    except Exception as e:
                        callback.enable()
                        msg = _("Failed to revoke signature: {exception}")
                        msg = msg.format(exception=e)
                        return callback.error(msg)
                    callback.enable()

        if run_policies:
            parent_object = self.get_parent_object()
            if parent_object:
                policy_hook = f"post_del_{self.type}"
                try:
                    self._run_parent_object_policies(policy_hook,
                                                    child_object=self,
                                                    callback=callback,
                                                    _caller=_caller)
                except PolicyException as e:
                    msg = str(e)
                    return callback.error(msg)
                except Exception as e:
                    config.raise_exception()
                    msg = str(e)
                    return callback.error(msg)

        # Call base class write method.
        result = super().delete(verbose_level=verbose_level,
                                                callback=callback,
                                                force=force,
                                                **kwargs)
        return result

    def get_orphan_acls(self):
        """ Get orphan ACLs of this object. """
        acl_list = []
        for x in self.acls:
            _acl = otpme_acl.decode(x)
            acl_oid = backend.get_oid(object_types=['role', 'token'],
                                        uuid=_acl.owner_uuid)
            # An ACL group that is gone leaves the ACL as empty as an
            # owner that is gone.
            if acl_oid and _acl.aclgroup_uuid:
                acl_oid = backend.get_oid(object_type="aclgroup",
                                        uuid=_acl.aclgroup_uuid)
            if acl_oid:
                continue
            acl_list.append(x)
        return acl_list

    @check_acls(acls=['remove:orphans'])
    @object_lock()
    @audit_log()
    @object_changelog("remove orphan ACLs")
    def remove_orphan_acls(
        self,
        force: bool=False,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Remove orphan ACLs. """
        acl_list = self.get_orphan_acls()

        if acl_list:
            msg = _("{object_type}|{object_name}: Found the following orphan ACLs: {acl_list}\nRemove?: ")
            msg = msg.format(object_type=self.type, object_name=self.name, acl_list=','.join(acl_list))
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()

        object_changed = False
        if acl_list:
            if verbose_level > 0:
                for i in acl_list:
                    msg = _("Removing orphan ACL: {acl}")
                    msg = msg.format(acl=i)
                    callback.send(msg)
            object_changed = True
            self.del_acl(raw_acls=list(acl_list),
                        force=True,
                        verify_acls=False,
                        callback=callback)

        if not object_changed:
            if verbose_level > 0:
                msg = _("No orphan ACLs found for {object_type}: {object_name}")
                msg = msg.format(object_type=self.type, object_name=self.name)
                return callback.ok(msg)
            return callback.ok()

        return self._cache(callback=callback)

    def get_orphan_policies(self):
        """ Get orphan policies of this object. """
        policy_list = []
        for x in self.policies:
            policy_oid = backend.get_oid(object_type="policy", uuid=x)
            if not policy_oid:
                policy_list.append(x)
        return policy_list

    @check_acls(acls=['remove:orphans'])
    @object_lock()
    @audit_log()
    @object_changelog("remove orphan policies")
    def remove_orphan_policies(
        self,
        force: bool=False,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Remove orphan policies. """
        policy_list = self.get_orphan_policies()

        if policy_list:
            msg = _("{object_type}|{object_name}: Found the following orphan policies: {policy_list}\nRemove?: ")
            msg = msg.format(object_type=self.type, object_name=self.name, policy_list=','.join(policy_list))
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()

        object_changed = False
        for i in policy_list:
            if verbose_level > 0:
                msg = _("Removing orphan policy: {policy}")
                msg = msg.format(policy=i)
                callback.send(msg)
            object_changed = True
            self.policies.remove(i)
            # Update index.
            self.del_index('policy', i)

        if not object_changed:
            if verbose_level > 0:
                msg = _("No orphan policies found for {object_type}: {object_name}")
                msg = msg.format(object_type=self.type, object_name=self.name)
                return callback.ok(msg)
            return callback.ok()

        return self._cache(callback=callback)

    def get_orphan_signatures(self):
        """ Get orphan signatures of this object. """
        signers_list = []
        for i in self.signatures:
            user_oid = backend.get_oid(object_type="user", uuid=i)
            if user_oid:
                continue
            signers_list.append(i)
        return signers_list

    @check_acls(acls=['remove:orphans'])
    @object_lock()
    @audit_log()
    @object_changelog("remove orphan signatures")
    def remove_orphan_signatures(
        self,
        force: bool=False,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Remove orphan signatures. """
        if not self.signable:
            return callback.ok()

        signers_list = self.get_orphan_signatures()

        if signers_list:
            msg = _("{object_type}|{object_name}: Found the following orphan signer UUIDs: {signers_list}\nRemove?: ")
            msg = msg.format(object_type=self.type, object_name=self.name, signers_list=','.join(signers_list))
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()

        object_changed = False
        for i in signers_list:
            if verbose_level > 0:
                msg = _("Removing orphan signature: {signature}")
                msg = msg.format(signature=i)
                callback.send(msg)
            object_changed = True
            self.signatures.pop(i)
            # Update index.
            self.del_index('signature', i)

        if not object_changed:
            if verbose_level > 0:
                msg = _("No orphan objects found for {object_type}: {object_name}")
                msg = msg.format(object_type=self.type, object_name=self.name)
                return callback.ok(msg)
            return callback.ok()

        return self._cache(callback=callback)

    @object_lock()
    def get_orphan_refs(self, attr, object_type, paired_dicts=None, kind="list"):
        """ Return orphan UUIDs referenced by self.<attr>: UUIDs with no
        existing backend object. Empty if the attribute is missing/None.

        kind:
            'list'             : self.<attr> is a list of UUIDs (plus any
                                 uuid-keyed paired_dicts). object_type applies.
            'dict_values'      : self.<attr> is a dict {key: uuid}. object_type
                                 applies to all values.
            'dict_lists'       : self.<attr> is a dict {key: [uuid, ...]}.
                                 object_type applies to all list items.
            'dict_lists_typed' : self.<attr> is a dict {object_type: [uuid,...]},
                                 i.e. the dict key IS the object type of its
                                 values (object_type arg ignored).
        """
        val = getattr(self, attr, None)
        orphans = []
        if kind == "list":
            uuids = set()
            if val:
                uuids.update(val)
            for dict_attr in (paired_dicts or []):
                dict_val = getattr(self, dict_attr, None)
                if dict_val:
                    uuids.update(dict_val)
            for x_uuid in uuids:
                if not backend.get_oid(object_type=object_type, uuid=x_uuid):
                    orphans.append(x_uuid)
        elif kind == "dict_values":
            if val:
                for x_uuid in set(val.values()):
                    if x_uuid and not backend.get_oid(object_type=object_type, uuid=x_uuid):
                        orphans.append(x_uuid)
        elif kind == "dict_lists":
            if val:
                seen = set()
                for x_list in val.values():
                    for x_uuid in (x_list or []):
                        if x_uuid in seen:
                            continue
                        seen.add(x_uuid)
                        if not backend.get_oid(object_type=object_type, uuid=x_uuid):
                            orphans.append(x_uuid)
        elif kind == "dict_lists_typed":
            if val:
                for x_type in val:
                    for x_uuid in (val[x_type] or []):
                        if not backend.get_oid(object_type=x_type, uuid=x_uuid):
                            orphans.append(x_uuid)
        elif kind == "value":
            # self.<attr> is a single UUID (or None).
            if val and not backend.get_oid(object_type=object_type, uuid=val):
                orphans.append(val)
        elif kind == "dict_values_typed":
            # self.<attr> is a dict {object_type: uuid}: the key IS the type.
            if val:
                for x_type in val:
                    x_uuid = val[x_type]
                    if x_uuid and not backend.get_oid(object_type=x_type, uuid=x_uuid):
                        orphans.append(x_uuid)
        elif kind == "dict_keys":
            # self.<attr> is a dict keyed by object UUID (e.g. share_keys per
            # user); the value is data, not a reference.
            if val:
                for x_uuid in val:
                    if not backend.get_oid(object_type=object_type, uuid=x_uuid):
                        orphans.append(x_uuid)
        return orphans

    def del_index_refs(self, uuids):
        """ Drop index entries that point at the given (orphan) UUIDs.

        Goes by value, not by key: the index key is not always the object
        type (child groups are indexed as "child_group", sync users as
        "sync_user"), and the same UUID can be indexed under more than one
        key. The referenced objects are gone, so no index entry may point
        at them anymore.
        """
        uuid_set = set(uuids)
        if not uuid_set:
            return
        for key in list(self.index):
            for value in list(self.index[key]):
                if value not in uuid_set:
                    continue
                self.del_index(key, value)

    def remove_orphan_refs(self, attr, object_type, paired_dicts=None,
        kind="list", orphans=None, verbose_level=0, callback=default_callback):
        """ Remove orphan UUIDs from self.<attr>. See get_orphan_refs() for the
        supported 'kind' values. Returns True if something was removed. """
        if orphans is None:
            orphans = self.get_orphan_refs(attr, object_type, paired_dicts, kind=kind)
        if not orphans:
            return False
        orphan_set = set(orphans)
        object_changed = False
        if verbose_level > 0:
            for x_uuid in orphans:
                msg = _("Removing orphan {attr} UUID: {uuid}")
                msg = msg.format(attr=attr, uuid=x_uuid)
                callback.send(msg)
        val = getattr(self, attr, None)
        if kind == "list":
            if val is not None:
                for x_uuid in orphans:
                    if x_uuid in val:
                        val.remove(x_uuid)
                        object_changed = True
            for dict_attr in (paired_dicts or []):
                ref_dict = getattr(self, dict_attr, None)
                if ref_dict is not None:
                    for x_uuid in orphans:
                        if x_uuid in ref_dict:
                            ref_dict.pop(x_uuid)
                            object_changed = True
        elif kind in ("dict_values", "dict_values_typed"):
            if val is not None:
                for x_key in list(val):
                    if val[x_key] in orphan_set:
                        val.pop(x_key)
                        object_changed = True
        elif kind == "value":
            if val is not None and val in orphan_set:
                setattr(self, attr, None)
                object_changed = True
        elif kind == "dict_keys":
            if val is not None:
                for x_key in list(val):
                    if x_key in orphan_set:
                        val.pop(x_key)
                        object_changed = True
        elif kind in ("dict_lists", "dict_lists_typed"):
            if val is not None:
                for x_key in list(val):
                    x_list = val[x_key]
                    if not x_list:
                        continue
                    for x_uuid in list(x_list):
                        if x_uuid in orphan_set:
                            x_list.remove(x_uuid)
                            object_changed = True
        if object_changed:
            # The removed UUIDs must not stay searchable.
            self.del_index_refs(orphan_set)
        return object_changed

    def get_orphan_config_params(self):
        """ The config parameters set on this object that point at objects
        that are gone, as [(parameter, orphans, report_only)].

        Asked of every parameter that registered <orphans> (see
        register_config_parameter()): only the parameter knows how its
        value is built. A parameter that is not registered any more is
        no business of this, "config -d" removes it.
        """
        found = []
        for parameter in sorted(self.config_params):
            try:
                para_data = config.get_config_parameter(parameter)
            except NotRegistered:
                continue
            get_orphans = para_data.get('orphans')
            if not get_orphans:
                continue
            orphans = get_orphans(self.config_params[parameter])
            if not orphans:
                continue
            report_only = para_data.get('orphans_report_only', False)
            found.append((parameter, orphans, report_only))
        return found

    def remove_orphan_config_entries(self, parameter, orphans,
        callback: JobCallback=default_callback):
        """ Take the orphans of a config parameter out, the way
        "config -d <object> <parameter> [<entry>]" does: a single UUID
        removes the parameter, an entry of a list only that entry. Setter,
        deller and what a site may not lose (set_config_param()) apply.
        No ACL of its own: remove_orphans() checked remove:orphans. """
        value = self.config_params.get(parameter)
        changed = False
        if isinstance(value, list):
            for entry in orphans:
                result = self.set_config_param(parameter,
                                            value=entry,
                                            delete=True,
                                            force=True,
                                            run_policies=False,
                                            verify_acls=False,
                                            callback=callback)
                if result:
                    changed = True
            return changed
        result = self.set_config_param(parameter,
                                    delete=True,
                                    force=True,
                                    run_policies=False,
                                    verify_acls=False,
                                    callback=callback)
        return bool(result)

    @check_acls(['remove:orphans'])
    @object_lock()
    @audit_log()
    @object_changelog("remove orphan objects")
    def remove_orphans(
        self,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        recursive: bool=False,
        extra_ref_lists=None,
        orphan_hooks=None,
        recursive_func=None,
        report_nothing: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Remove orphan UUIDs (central engine).

        Handles orphan ACLs, policies and signatures plus any reference lists
        passed via extra_ref_lists - a list of
        (attr, object_type[, paired_dict_attrs[, kind]]) tuples (see
        get_orphan_refs() for the supported kinds). Odd structures can be
        covered via orphan_hooks: a list of {'label', 'get', 'remove'} dicts
        (get()->[display items], remove(items)->bool). Child classes keep a thin
        override that declares these and calls super().remove_orphans(...). A
        single confirmation is shown for everything found.

        recursive_func walks the members with report_nothing=False: a
        member with nothing to clean up says nothing, or a unit of 500
        objects answers with 500 lines.
        """
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("remove_orphans",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = _("Error running policies: {e}")
                msg = msg.format(e=e)
                return callback.error(msg)

        # Detect orphans.
        acl_list = self.get_orphan_acls()
        policy_list = self.get_orphan_policies()
        signature_list = self.get_orphan_signatures()
        ref_found = []
        for ref_entry in (extra_ref_lists or []):
            attr = ref_entry[0]
            object_type = ref_entry[1]
            paired_dicts = ref_entry[2] if len(ref_entry) > 2 else None
            kind = ref_entry[3] if len(ref_entry) > 3 else "list"
            orphans = self.get_orphan_refs(attr, object_type, paired_dicts, kind=kind)
            if orphans:
                ref_found.append((attr, object_type, paired_dicts, kind, orphans))
        hooks_found = []
        for hook in (orphan_hooks or []):
            items = hook['get']()
            if items:
                hooks_found.append((hook, items))
        config_found = self.get_orphan_config_params()
        # The time of a member that is gone, or is an orphan itself.
        auto_remove_found = self.get_orphan_auto_removes()
        for attr, object_type, paired_dicts, kind, orphans in ref_found:
            for x_uuid in orphans:
                x_key = f"{attr}:{x_uuid}"
                if x_key in self.auto_remove and x_key not in auto_remove_found:
                    auto_remove_found.append(x_key)

        # Single confirmation for everything found.
        msg = ""
        if acl_list:
            msg += _("{type}|{name}: Found the following orphan ACLs: {x}\n").format(
                    type=self.type, name=self.name, x=','.join(acl_list))
        if policy_list:
            msg += _("{type}|{name}: Found the following orphan policies: {x}\n").format(
                    type=self.type, name=self.name, x=','.join(policy_list))
        if signature_list:
            msg += _("{type}|{name}: Found the following orphan signatures: {x}\n").format(
                    type=self.type, name=self.name, x=','.join(signature_list))
        for attr, object_type, paired_dicts, kind, orphans in ref_found:
            msg += _("{type}|{name}: Found the following orphan {attr} UUIDs: {x}\n").format(
                    type=self.type, name=self.name, attr=attr, x=','.join(orphans))
        for hook, items in hooks_found:
            msg += _("{type}|{name}: Found the following orphan {label}: {x}\n").format(
                    type=self.type, name=self.name, label=hook['label'],
                    x=','.join(str(i) for i in items))
        for parameter, orphans, report_only in config_found:
            if report_only:
                # Said, not asked: nothing is done with it here.
                note = _("{type}|{name}: Config parameter {parameter} names objects that are gone, change it by hand: {x}")
                note = note.format(type=self.type, name=self.name,
                                parameter=parameter, x=','.join(orphans))
                callback.send(note)
                continue
            msg += _("{type}|{name}: Found the following orphan entries of config parameter {parameter}: {x}\n").format(
                    type=self.type, name=self.name, parameter=parameter,
                    x=','.join(orphans))
        if auto_remove_found:
            msg += _("{type}|{name}: Found the following orphan auto remove entries: {x}\n").format(
                    type=self.type, name=self.name, x=','.join(auto_remove_found))
        if msg:
            msg = _("{msg}Remove? ").format(msg=msg)
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()

        # Remove.
        object_changed = False
        if acl_list:
            if self.remove_orphan_acls(force=True, verbose_level=verbose_level,
                                        callback=callback):
                object_changed = True
        if policy_list:
            if self.remove_orphan_policies(force=True, verbose_level=verbose_level,
                                        callback=callback):
                object_changed = True
        if signature_list:
            if self.remove_orphan_signatures(force=True, verbose_level=verbose_level,
                                        callback=callback):
                object_changed = True
        for attr, object_type, paired_dicts, kind, orphans in ref_found:
            if self.remove_orphan_refs(attr, object_type, paired_dicts, kind=kind,
                                    orphans=orphans, verbose_level=verbose_level,
                                    callback=callback):
                object_changed = True
        for hook, items in hooks_found:
            if hook['remove'](items):
                object_changed = True
        for parameter, orphans, report_only in config_found:
            if report_only:
                continue
            if self.remove_orphan_config_entries(parameter, orphans,
                                                callback=callback):
                object_changed = True
        for x_key in auto_remove_found:
            member_list, member_uuid = x_key.split(":", 1)
            if self.clear_auto_remove(member_list, member_uuid):
                object_changed = True

        # Optional type specific recursive cascade. Each member writes
        # itself, and what it answers says nothing about this object:
        # callback.ok() is True with a change and without one, and
        # counting it here wrote this object and put "remove orphan
        # objects" into its changelog where nothing was removed.
        if recursive and recursive_func is not None:
            recursive_func(force=force, verbose_level=verbose_level,
                            recursive=recursive, callback=callback)

        if not object_changed:
            if not report_nothing:
                return callback.ok()
            # What was only said above is not "nothing found".
            if [x for x in config_found if x[2]]:
                return callback.ok()
            msg = _("No orphan objects found for {type}: {name}")
            msg = msg.format(type=self.type, name=self.name)
            return callback.ok(msg)

        return self._cache(callback=callback)

    @audit_log()
    @object_changelog("set config parameter {parameter}")
    def set_config_param(
        self,
        parameter: str,
        # A config parameter can be of any of these (ctype of
        # register_config_parameter()), and set_default_config_params()
        # hands on the default as it is, a list one as a list.
        value: Union[str,int,float,bool,list,None]=None,
        delete: bool=False,
        append: bool=False,
        force: bool=False,
        _caller: str="API",
        run_policies: bool=True,
        verify_acls: bool=True,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Set config parameter. """
        # Try to get config parameter.
        try:
            para_data = config.get_config_parameter(parameter)
        except NotRegistered:
            # A parameter that was renamed or dropped since somebody set
            # it is still sitting in the object config, and after the
            # next daemon start nothing registered describes it any
            # more. Removing it has to stay possible -- a rename would
            # otherwise leave a value behind that nobody can get rid of.
            #
            # Only removing it, and only as a whole: without a
            # registration there is no setter to resolve a single value
            # with, no type to check it against, and no per-parameter
            # ACL to ask. So this asks for an admin instead.
            if not delete or value is not None:
                msg = _("Invalid parameter: {obj}: {param}")
                msg = msg.format(obj=self, param=parameter)
                return callback.error(msg)
            if verify_acls:
                msg = _("You need to be admin to remove an unknown config parameter.")
                if not require_admin(self, "set_config_param", msg,
                                    callback=callback,
                                    config_param=parameter):
                    return False
            if run_policies:
                try:
                    self.run_policies("set_config_parameter",
                                    callback=callback,
                                    _caller=_caller)
                except Exception as e:
                    msg = str(e)
                    return callback.error(msg)
            try:
                self.config_params.pop(parameter)
            except KeyError:
                msg = _("Config parameter not set.")
                return callback.error(msg)
            self.del_index('config', parameter)
            self.set_changelog(f"removed unknown config parameter '{parameter}'")
            return self._cache(callback=callback)
        # A realm holds no config parameters: nothing reads them. The
        # resolution of a parameter ends at the site (see
        # get_config_parameter()), so a value here would never be used.
        # Removing one that is still there stays possible.
        if self.type == "realm" and not delete:
            msg = _("A realm cannot hold config parameters.")
            return callback.error(msg)
        if verify_acls and not self.verify_acl(f'set:config:{parameter}'):
            msg = denied_msg(self, f'set:config:{parameter}')
            return callback.error(msg)
        # Some parameters take effect outside the object they are set on
        # (a filesystem path, a reference to a privileged object), so no ACL
        # on this object can say whether the value is acceptable. Checked
        # here rather than in the setters: this also covers deletion, which
        # never reaches the setter, and parameters that have no setter.
        if verify_acls and para_data.get('admin_only', False):
            msg = _("You need to be admin to change this config parameter.")
            if not require_admin(self, "set_config_param", msg,
                                callback=callback,
                                config_param=parameter):
                return False
        # And some set a boundary the admins of the site are kept inside
        # of, so not even the ADMIN role may move it.
        if verify_acls and para_data.get('superuser_only', False):
            msg = _("You need to be superuser to change this config parameter.")
            if not require_admin(self, "set_config_param", msg,
                                callback=callback,
                                superuser=True,
                                config_param=parameter):
                return False
        if run_policies:
            try:
                self.run_policies("set_config_parameter",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)
        # Rember value for changelog.
        changelog_value = value
        # Get value type.
        value_type = para_data['type']
        try:
            para_getter = para_data['getter']
        except Exception:
            para_getter = None
        try:
            para_setter = para_data['setter']
        except Exception:
            para_setter = None
        # Delete config parameter.
        if delete:
            if value and para_data.get('merging_setter', False):
                # The setter takes the value out and hands back what is
                # left, see register_config_parameter().
                if parameter not in self.config_params:
                    msg = _("Config parameter not set.")
                    return callback.error(msg)
                try:
                    value = para_setter(value,
                                    config_object=self,
                                    delete=True,
                                    callback=callback)
                except Exception as e:
                    msg = _("Failed to set config parameter: {parameter}: {e}")
                    msg = msg.format(parameter=parameter, e=e)
                    return callback.error(msg)
                # Popped first, see the end of this method.
                self.config_params.pop(parameter)
                self.config_params[parameter] = value
                if para_data.get('sensitive', False):
                    self.set_changelog(f"removed value from '{parameter}'")
                else:
                    self.set_changelog(f"removed value '{changelog_value}' from '{parameter}'")
                return self._cache(callback=callback)
            if value:
                try:
                    if para_setter:
                        # The setter runs on removal too (we store resolved
                        # values, e.g. UUIDs). It gets the delete flag because
                        # some checks only make sense when assigning a value,
                        # and must not make an existing value unremovable.
                        value = para_setter(value, delete=True)
                        # If the parameter value type is list we get list and
                        # need to use the first value.
                        if value_type == list:
                            value = value[0]
                except Exception:
                    pass
                # The last value. An empty list stops the walk up to the
                # unit and the site (see _get_config_parameter()), so
                # leaving one behind would turn the parameter off for this
                # object without anybody seeing it. Below the site the
                # parameter goes, and the object takes the value above it
                # again. Whoever wants it off sets it empty (allow_empty).
                #
                # On a site nothing is above it. A parameter without a
                # default goes there too: unset and empty mean the same at
                # the end of the walk. One with a default stays, the way
                # it cannot be removed with -d alone (below): emptied it
                # would no longer mean its default. If the default is
                # empty itself, an empty list is the default.
                current_value = self.config_params.get(parameter)
                if isinstance(current_value, list) and current_value == [value]:
                    site_default = None
                    if self.type == "site":
                        site_default = para_data.get('default', None)
                    if site_default:
                        msg = _("Config parameter has a default and its last value cannot be removed from a site: {parameter}")
                        msg = msg.format(parameter=parameter)
                        return callback.error(msg)
                    if site_default is None:
                        self.config_params.pop(parameter)
                        self.del_index('config', parameter)
                        if para_data.get('sensitive', False):
                            self.set_changelog(f"removed last value from '{parameter}', removed config parameter")
                        else:
                            self.set_changelog(f"removed last value '{changelog_value}' from '{parameter}', removed config parameter")
                        return self._cache(callback=callback)
                try:
                    self.config_params[parameter].remove(value)
                except KeyError:
                    msg = _("Config parameter not set.")
                    return callback.error(msg)
                except ValueError:
                    msg = _("Config parameter does not have value: {value}")
                    msg = msg.format(value=value)
                    return callback.error(msg)
                if para_data.get('sensitive', False):
                    self.set_changelog(f"removed value from '{parameter}'")
                else:
                    self.set_changelog(f"removed value '{changelog_value}' from '{parameter}'")
                return self._cache(callback=callback)
            else:
                # A site gets the default of every parameter written into
                # it when it is created (Site.add() -> set_default_config_
                # params()), and nothing ever writes it again. The
                # resolution ends at the site, so removing one here would
                # leave every object below it without a value -- and what
                # an unset parameter means is up to whoever reads it.
                # Getting it back takes otpme-site upgrade, which is not
                # what somebody removing a parameter has in mind.
                #
                # Only on a site: on a unit, user or token a removed
                # parameter simply falls back to the value above it.
                if self.type == "site":
                    has_default = para_data.get('default', None) is not None
                    if not has_default and para_data.get('default_genner', None):
                        has_default = para_data.get('gen_default_on_create', False)
                    if has_default:
                        msg = _("Config parameter has a default and cannot be removed from a site: {parameter}")
                        msg = msg.format(parameter=parameter)
                        return callback.error(msg)
                try:
                    deller = para_data['deller']
                except KeyError:
                    deller = None
                if deller:
                    try:
                        deller(self, callback=callback)
                    except Exception as e:
                        msg = _("Failed to run deller.")
                        return callback.error(msg)
                try:
                    self.config_params.pop(parameter)
                except KeyError:
                    msg = _("Config parameter not set.")
                    return callback.error(msg)
                self.del_index('config', parameter)
                self.set_changelog(f"removed config parameter '{parameter}'")
                return self._cache(callback=callback)
        try:
            object_types = para_data['object_types']
        except Exception:
            object_types = []
        if self.type not in object_types:
            msg = _("Config parameter not valid for object type: {object_type}")
            msg = msg.format(object_type=self.type)
            return callback.error(msg)
        # An empty value ("" from the command line) turns the parameter
        # off for this object: it stops the walk up to the unit and the
        # site. Only where the parameter allows it, see allow_empty in
        # register_config_parameter(). [] is not taken as asking for it:
        # that is what a site gets written as the default of a list
        # parameter whose default is empty.
        #
        # Elsewhere "" goes to the setter as it always did. Some setters
        # make [] of it themselves, and some refuse it with their own
        # message.
        set_empty = False
        if isinstance(value, str) and value == "":
            set_empty = para_data.get('allow_empty', False)
        if set_empty:
            if append:
                msg = _("An empty value cannot be added: {parameter}")
                msg = msg.format(parameter=parameter)
                return callback.error(msg)
            if value_type == list:
                value = []
        try:
            warn_if_exists = para_data['warn_if_exists']
        except KeyError:
            warn_if_exists = False
        if warn_if_exists and not append and not force:
            if parameter in self.config_params:
                msg = _("Warning, parameter already set. Override?: ")
                if not self.ask_change_confirmation(msg, force=False, callback=callback):
                    return callback.abort()
        if value is None:
            # Try to get the default value.
            try:
                value = para_data['default']
                changelog_value = value
            except KeyError:
                pass
            else:
                if para_getter and value:
                    try:
                        value = para_getter(value)
                    except Exception as e:
                        msg = _("Failed to run para getter for default value: {parameter}: {value}: {e}")
                        msg = msg.format(parameter=parameter, value=value, e=e)
                        return callback.error(msg)
        if value is None:
            # Try to get the default value genner.
            try:
                default_genner = para_data['default_genner']
            except KeyError:
                default_genner = None
            if default_genner:
                try:
                    value = default_genner(config_object=self, callback=callback)
                    changelog_value = value
                except Exception as e:
                    msg = _("Failed to generate default value: {e}")
                    msg = msg.format(e=e)
                    return callback.error(msg)
        if value is None:
            msg = _("Cannot determine default value.")
            return callback.error(msg)
        # Resolve value. The setter gets the append flag because a list
        # parameter may need to validate the new values against the ones we
        # already have (e.g. only one VLAN per site). Not for an empty
        # value: there is nothing to resolve or to check access to.
        if para_setter and not set_empty:
            try:
                value = para_setter(value,
                                config_object=self,
                                append=append,
                                callback=callback)
            except Exception as e:
                msg = _("Failed to set config parameter: {parameter}: {e}")
                msg = msg.format(parameter=parameter, e=e)
                return callback.error(msg)

        try:
            valid_values = para_data['valid_values']
        except Exception:
            valid_values = []

        if not isinstance(value, value_type):
            msg = _("Parameter <{parameter}> needs to be of type: {value_type}")
            msg = msg.format(parameter=parameter, value_type=value_type)
            return callback.error(msg)

        if valid_values and not set_empty:
            if value not in valid_values:
                msg = _("Invalid value: {param}: {val}")
                msg = msg.format(param=parameter, val=value)
                return callback.error(msg)

        if parameter not in self.config_params:
            append = False
        # A merging setter has added the value already and hands back the
        # whole of it, see register_config_parameter().
        add_values = append
        if para_data.get('merging_setter', False):
            add_values = False

        if add_values:
            # Remove values we already have and warn.
            for x in list(value):
                if x not in self.config_params[parameter]:
                    continue
                msg = _("Value already exists.")
                callback.error(msg)
                value.remove(x)
            if value:
                self.config_params[parameter] += value
        else:
            # We need to pop out paramter which may be a list
            # to prevent problems with IncrementalList().
            try:
                self.config_params.pop(parameter)
            except KeyError:
                pass
            self.config_params[parameter] = value

        # add_index() ignores a name that is already there (e.g. append).
        self.add_index('config', parameter)

        # Record the change in the object changelog. The action text only names
        # the parameter (see the object_changelog decorator); append the actual
        # value here, but never for sensitive parameters (e.g.
        # backup_repo_password) to keep secrets out of the changelog.
        if not para_data.get('sensitive', False):
            if append:
                self.set_changelog(f"add '{changelog_value}'")
            else:
                self.set_changelog(f"set to '{changelog_value}'")
        # Use _cache() (not _write()) so the change rides the running
        # transaction -- the object_changelog decorator appends its entry after
        # this method returns and relies on that deferred write to persist it.
        return self._cache(callback=callback)

    def show_config_parameters(
        self,
        parameter: Union[str,None]=None,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        if parameter is not None:
            try:
                para_data = config.get_config_parameter(parameter)
            except NotRegistered:
                msg = _("Unknown parameter: {parameter}")
                msg = msg.format(parameter=parameter)
                return callback.error(msg)
            if not self.verify_acl(f'view:config:{parameter}'):
                msg = denied_msg(self, f'view:config:{parameter}')
                return callback.error(msg)
        if run_policies:
            try:
                self.run_policies("show_config_parameters",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                msg = str(e)
                return callback.error(msg)
        if parameter is not None:
            try:
                para_getter = para_data['getter']
            except Exception:
                para_getter = None
            try:
                value = self.config_params[parameter]
            except KeyError:
                msg = _("Parameter not set: {parameter}")
                msg = msg.format(parameter=parameter)
                return callback.error(msg)
            if para_getter and not is_empty_value(value):
                value = para_getter(value)
            return callback.ok(value)
        config_params = {}
        for para in sorted(self.config_params):
            if not self.verify_acl(f'view:config:{para}'):
                #config_params[para] = "<hidden>"
                continue
            try:
                para_data = config.get_config_parameter(para)
            except NotRegistered:
                # Left over from a rename or a dropped feature. Listed
                # so somebody can see there is something to clean up --
                # set_config_param() takes the name for deletion -- and
                # marked as unknown, because the value is whatever the
                # old setter stored (UUIDs, mostly) and there is nothing
                # registered left to make it readable. Only for admins,
                # who are the only ones who may remove it.
                if config.auth_token and not config.auth_token.is_admin():
                    continue
                config_params[f"{para} (unknown)"] = self.config_params[para]
                continue
            try:
                para_getter = para_data['getter']
            except Exception:
                para_getter = None
            value = self.config_params[para]
            if para_getter and not is_empty_value(value):
                try:
                    value = para_getter(value)
                except Exception as e:
                    msg = _("Invalid config parameter: {e}")
                    msg = msg.format(e=e)
                    callback.error(msg)
            config_params[para] = value
        return callback.ok(config_params, return_value=True)

    def show_config(
        self,
        config_lines: Union[List,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Show object config. """
        if config_lines is None:
            config_lines = []
        if not self.verify_acl("view:object"):
            msg = denied_msg(self, "view:object")
            return callback.error(msg, exception=PermissionDenied)

        lines = []
        lines.append(f'OID="{self.oid.full_oid}"')
        lines.append(f'UUID="{self.uuid}"')

        if self.verify_acl("view:status") \
        or self.verify_acl("enable:object") \
        or self.verify_acl("disable:object"):
            lines.append(f'ENABLED="{self.enabled}"')
        else:
            lines.append('ENABLED=""')

        if self.verify_acl("view:auto_disable") \
        or self.verify_acl("edit:auto_disable"):
            lines.append(f'AUTO_DISABLE="{self.auto_disable_time}"')
            lines.append(f'UNUSED_DISABLE="{self.unused_disable}"')
        else:
            lines.append('AUTO_DISABLE=""')
            lines.append('UNUSED_DISABLE=""')

        if self.auto_delete_supported:
            if self.verify_acl("view:auto_delete") \
            or self.verify_acl("edit:auto_delete"):
                lines.append(f'AUTO_DELETE="{self.auto_delete_time}"')
                lines.append(f'UNUSED_DELETE="{self.unused_delete}"')
            else:
                lines.append('AUTO_DELETE=""')
                lines.append('UNUSED_DELETE=""')

        if self.verify_acl("view:extension") \
        or self.verify_acl("add:extension") \
        or self.verify_acl("remove:extension"):
            lines.append(f'EXTENSIONS="{",".join(self.extensions)}"')
        else:
            lines.append('EXTENSIONS=""')

        if self.realm:
            lines.append(f'REALM="{self.realm}"')
        if self.site:
            lines.append(f'SITE="{self.site}"')

        if self.unit:
            lines.append(f'UNIT="{self.unit}"')

        if self.secret:
            if self.verify_acl("view_all:secret"):
                lines.append(f'SECRET="{self.secret}"')
            else:
                lines.append('SECRET=""')

        if self.cert:
            if self.verify_acl("view:cert") \
            or self.verify_acl("edit:cert") \
            or self.verify_acl("view_public"):
                lines.append(f'CERT="{self.cert}"')
            else:
                lines.append('CERT=""')

        # The private key: plain view must not show it, see
        # otpme_acl.check_acl(). The same ACL as get_cert_key() (the
        # dump_key command), so one ACL gives the key both ways.
        if self.key:
            if self.verify_acl("view_all:key") \
            or self.verify_acl("edit:key"):
                lines.append(f'KEY="{self.key}"')
            else:
                lines.append('KEY=""')

        # Include config lines from child class.
        if config_lines:
            lines += config_lines

        if self.acl_inheritance_enabled is not None:
            if self.verify_acl("view:acl_inheritance") \
            or self.verify_acl("enable:acl_inheritance") \
            or self.verify_acl("disable:acl_inheritance"):
                lines.append(f'ACL_INHERITANCE_ENABLED="{self.acl_inheritance_enabled}"')
            else:
                lines.append('ACL_INHERITANCE_ENABLED=""')

        pol_list = []
        for x in self.policies:
            p = backend.get_object(object_type="policy", uuid=x)
            if p:
                pol_list.append(p.name)
            else:
                pol_list.append(x)

        policies = ",".join(pol_list)
        if self.verify_acl("view:policies") \
        or self.verify_acl("assign:policy") \
        or self.verify_acl("remove:policy"):
            lines.append(f'POLICIES="{policies}"')
        else:
            lines.append('POLICIES=""')

        policy_options = {}
        for uuid in self.policy_options:
            policy = backend.get_object(object_type="policy", uuid=uuid)
            # Skip orphan policies.
            if not policy:
                continue
            policy_options[policy.name] = self.policy_options[uuid]
        lines.append(f'POLICY_OPTIONS="{policy_options}"')

        if self.signatures:
            signatures = []
            for uuid in self.signatures:
                user = backend.get_object(object_type="user", uuid=uuid)
                if user:
                    username = user.name
                else:
                    username = uuid
                for sign_id in self.signatures[uuid]:
                    signature = self.load_sign(uuid, sign_id)
                    sign_info = signature.get_sign_info()
                    sign_info = sign_info['tags']
                    sign_info = ", ".join(sign_info)
                    x = f"{username}:[{sign_info}]"
                    signatures.append(x)
            lines.append(f'SIGNATURES="{",".join(signatures)}"')

        resolver = ""
        if self.verify_acl("view:resolver"):
            if self.resolver:
                r = backend.get_object(object_type="resolver",
                                        uuid=self.resolver)
                if r:
                    resolver = r.name
        lines.append(f'RESOLVER="{resolver}"')

        resolver_key = ""
        if self.verify_acl("view:resolver_key"):
            if self.resolver_key:
                resolver_key = self.resolver_key
        lines.append(f'RESOLVER_KEY="{resolver_key}"')

        resolver_checksum = ""
        if self.verify_acl("view:resolver_checksum"):
            if self.resolver_checksum:
                resolver_checksum = self.resolver_checksum
        lines.append(f'RESOLVER_CHECKSUM="{resolver_checksum}"')

        dynamic_groups = "-"
        if self.dynamic_groups:
            if self.verify_acl("view:dynamic_groups"):
                dynamic_groups = ",".join(self.dynamic_groups)
            lines.append(f'DYNAMIC_GROUPS="{dynamic_groups}"')

        if self.verify_acl("view:description") \
        or self.verify_acl("edit:description"):
            lines.append(f'DESCRIPTION="{self.description}"')
        else:
            lines.append('DESCRIPTION=""')

        if self.verify_acl("view:info") \
        or self.verify_acl("edit:info"):
            lines.append(f'INFO="{dict(self.info)}"')
        else:
            lines.append('INFO=""')

        origin = backend.get_object(uuid=self.origin)
        if not origin:
            origin = self.origin_cache
        lines.append(f'ORIGIN="{origin}"')
        lines.append(f'CHECKSUM="{self.checksum}"')
        lines.append(f'SYNC_CHECKSUM="{self.sync_checksum}"')

        creator = ""
        if self.creator:
            if self.verify_acl("view:creator"):
                if self.creator:
                    for x in config.tree_object_types:
                        creator = backend.get_oid(object_type=x,
                                                uuid=self.creator)
                        if creator:
                            break
                if not creator:
                    if self.creator_cache:
                        creator = f"{self.creator_cache} (deleted)"
                    else:
                        creator = "Unknown"
        lines.append(f'CREATOR="{creator}"')

        create_time = ""
        if self.create_time:
            if self.verify_acl("view:create_time"):
                create_time = datetime.datetime.fromtimestamp(self.create_time)
        lines.append(f'CREATE_TIME="{create_time}"')

        last_modified = ""
        if self.last_modified:
            if self.verify_acl("view:last_modified"):
                last_modified = datetime.datetime.fromtimestamp(self.last_modified)
        lines.append(f'LAST_MODIFIED="{last_modified}"')

        last_modified_by = ""
        if self.last_modified_by:
            if self.verify_acl("view:last_modified_by"):
                if stuff.is_uuid(self.last_modified_by):
                    for x in config.tree_object_types:
                        modifier = backend.get_oid(object_type=x,
                                                uuid=self.last_modified_by)
                        if modifier:
                            break
                    if not modifier:
                        if self.last_modified_by_cache:
                            modifier = self.last_modified_by_cache
                        else:
                            modifier = "Unknown"
                else:
                    last_modified_by = self.last_modified_by
        lines.append(f'LAST_MODIFIED_BY="{last_modified_by}"')

        if self.track_last_used:
            last_used = ""
            if self.verify_acl("view:last_used"):
                if self.last_used == 0:
                    last_used = "Never"
                else:
                    last_used = self.get_last_used_time(return_type="date")
            lines.append(f'LAST_USED="{last_used}"')

        output = ""
        count = 0
        for line in lines:
            count += 1
            if count == len(lines):
                output_line = str(line)
            else:
                output_line = str(line + "\n")
            output += str(output_line)

        return callback.ok(output, return_value=True)

@match_class_typing
class OTPmeClientObject(OTPmeObject):
    """ OTPme client object class. """
    def __init__(self, *args, **kwargs):
        self.logins_limited = False
        # Call parent class init.
        super().__init__(*args, **kwargs)

    def _get_object_config(self, object_config: Union[dict,None]=None):
        """ Get object config dict """
        base_config = {
                        'LOGINS_LIMITED'       : {
                                                        'var_name'  : 'logins_limited',
                                                        'type'      : bool,
                                                        'required'  : False,
                                                    },
                        }

        _object_config = {}
        # Merge child config with base host config.
        for i in base_config:
            if i in object_config:
                conf = object_config[i]
                object_config.pop(i)
            else:
                conf = base_config[i]
                _object_config[i] = conf

        for i in object_config:
            _object_config[i] = object_config[i]

        return _object_config

    def add(self, *args, **kwargs):
        """ Add object. """
        self.update_index('logins_limited', self.logins_limited)
        return super().add(*args, **kwargs)

    @check_acls(['limit_logins'])
    @object_lock()
    @audit_log()
    @object_changelog("limit logins")
    def limit_logins(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Limit logins. """
        if self.logins_limited:
            return callback.error(_("Logins already limited."))

        msg = _("Limit logins of {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("limit_logins",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()
        self.logins_limited = True
        self.update_index('logins_limited', self.logins_limited)
        return self._cache(callback=callback)

    @check_acls(['unlimit_logins'])
    @object_lock()
    @audit_log()
    @object_changelog("unlimit logins")
    def unlimit_logins(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Unlimit logins. """
        if not self.logins_limited:
            return callback.error(_("Logins already unlimited."))

        msg = _("Unlimit logins of {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("unlimit_logins",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()
        self.logins_limited = False
        self.update_index('logins_limited', self.logins_limited)
        return self._cache(callback=callback)

    def authorize_token(
        self,
        token: OTPmeBaseObject,
        login_interface: Union[str,None]=None,
        ):
        """
        Check if given token is allowed to login to this host/node/client.
        """
        success_policy_types = []
        login_interface_valid_by = None
        login_interface_neg = f"-{login_interface}"

        if self.type != "client" \
        and self.type != "node" \
        and self.type != "host":
            msg = _("Invalid object type: {object_type}")
            msg = msg.format(object_type=self.type)
            raise OTPmeException(msg)

        if token.is_admin():
            return True

        if self.type != "client":
            if login_interface is not None:
                if login_interface not in config.valid_token_login_interfaces:
                    msg = _("Unknown login interface: {login_interface}")
                    msg = msg.format(login_interface=login_interface)
                    raise LoginInterfaceException(msg)

        if self.logins_limited:
            if not self.is_assigned_token(token.uuid):
                msg = _("Logins limited: Token not assigned: {token}")
                msg = msg.format(token=token)
                raise LoginsLimited(msg)

        # Try to get valid login interfaces of this object.
        try:
            x_login_interface_opts = self.token_login_interfaces[token.uuid]
        except Exception:
            x_login_interface_opts = []

        def split_opts(opts):
            """ Split login interface options in pos/neg (e.g. -gui). """
            pos_opts = []
            neg_otps = []
            for x in opts:
                if x.startswith("-"):
                    neg_otps.append(x)
                    continue
                pos_opts.append(x)
            return pos_opts, neg_otps

        # Check login interface config option of this object.
        if x_login_interface_opts:
            pos_opts, neg_otps = split_opts(x_login_interface_opts)
            if neg_otps and login_interface_neg in neg_otps:
                msg = _("Access denied by login interface option: {object_oid}: {login_interface_neg}")
                msg = msg.format(object_oid=self.oid, login_interface_neg=login_interface_neg)
                raise LoginInterfaceException(msg)
            if pos_opts and login_interface not in pos_opts:
                msg = _("Access denied: Login interface not allowed: {object_oid}: {login_interface}")
                msg = msg.format(object_oid=self.oid, login_interface=login_interface)
                raise LoginInterfaceException(msg)
            if pos_opts:
                login_interface_valid_by = self.oid

        # Check login interface config option of accessgroup.
        if not login_interface_valid_by:
            if self.type == "client":
                auth_access_group = self.access_group
            else:
                auth_access_group = config.realm_access_group

            # Get auth accessgroup.
            result = backend.search(object_type="accessgroup",
                                    attribute="name",
                                    value=auth_access_group,
                                    return_type="instance",
                                    realm=self.realm,
                                    site=self.site)
            if not result:
                msg = _("Unable to find accessgroup: {auth_access_group}")
                msg = msg.format(auth_access_group=auth_access_group)
                raise OTPmeException(msg)
            auth_ag = result[0]

            # Get valid login interfaces from accessgroup.
            try:
                x_login_interface_opts = auth_ag.token_login_interfaces[token.uuid]
            except Exception:
                x_login_interface_opts = []

            if x_login_interface_opts:
                pos_opts, neg_otps = split_opts(x_login_interface_opts)
                if neg_otps and login_interface_neg in neg_otps:
                    msg = _("Access denied by login interface option: {auth_ag_oid}: {login_interface_neg}")
                    msg = msg.format(auth_ag_oid=auth_ag.oid, login_interface_neg=login_interface_neg)
                    raise LoginInterfaceException(msg)
                if pos_opts and login_interface not in pos_opts:
                    msg = _("Access denied: Login interface not allowed: {auth_ag_oid}: {login_interface}")
                    msg = msg.format(auth_ag_oid=auth_ag.oid, login_interface=login_interface)
                    raise LoginInterfaceException(msg)
                if pos_opts:
                    login_interface_valid_by = auth_ag.oid

        # Check roles the token is a member of. The direct ones, and
        # for the login interfaces below only: those are an option of
        # one assignment (add_token -i), so they sit on the role the
        # token was put into and nowhere else. Which roles a policy of
        # the chain comes from is another question, see get_auth_roles()
        # further down.
        token_assigned_roles = []
        token_roles = token.get_roles(return_type="instance")
        for role in token_roles:
            if not role.enabled:
                continue
            # Skip roles that are not assigned to this object.
            if not self.is_assigned_role(role.uuid):
                continue
            token_assigned_roles.append(role)
        if not login_interface_valid_by:
            for role in token_assigned_roles:
                if token.uuid not in role.token_login_interfaces:
                    continue
                x_login_interface_opts = role.token_login_interfaces[token.uuid]
                if not x_login_interface_opts:
                    continue
                pos_opts, neg_otps = split_opts(x_login_interface_opts)
                if neg_otps and login_interface_neg in neg_otps:
                    msg = _("Access denied by login interface option: {role_oid}: {login_interface_neg}")
                    msg = msg.format(role_oid=role.oid, login_interface_neg=login_interface_neg)
                    raise LoginInterfaceException(msg)
                if pos_opts and login_interface not in pos_opts:
                    msg = _("Access denied: Login interface not allowed: {role_oid}: {login_interface}")
                    msg = msg.format(role_oid=role.oid, login_interface=login_interface)
                    raise LoginInterfaceException(msg)
                if not pos_opts:
                    continue
                login_interface_valid_by = role.oid

        # Log some useful debug message.
        if login_interface_valid_by:
            log_msg = _("Login interface valid by: {login_interface_valid_by}: {login_interface}", log=True)[1]
            log_msg = log_msg.format(login_interface_valid_by=login_interface_valid_by, login_interface=login_interface)
            logger.debug(log_msg)

        # Check host/node/client policies.
        self.run_policies("authenticate")
        self.run_policies("authorize", token=token)

        # Check role policies.
        from otpme.lib.classes.role import get_roles
        def nested_roles(role):
            return get_roles(role.uuid,
                            recursive=True,
                            return_type="instance")
        auth_roles = get_auth_roles(self.get_roles(return_type="instance"),
                                    token.uuid,
                                    nested_roles)
        for role in auth_roles:
            success_policy_types += role.run_policies("authenticate")
            success_policy_types += role.run_policies("authorize",
                                                    token=token)

@match_class_typing
class OTPmeDataObject(OTPmeBaseObject):
    """ Generic OTPme object. """
    def __init__(
        self,
        object_id: Union[oid.OTPmeOid,None]=None,
        realm: Union[str,None]=None,
        site: Union[str,None]=None,
        object_config: Union[ObjectConfig,dict,None]=None,
        **kwargs,
        ):
        # Call parent class init.
        super().__init__(object_config=object_config, **kwargs)

        self._base_sync_fields = {
                    'node'  : {
                        'untrusted'  : [
                            "UUID",
                            "REALM",
                            "SITE",
                            "TYPE",
                            "INDEX",
                            "CHECKSUM",
                            "SYNC_CHECKSUM",
                            "SALT",
                            "CREATE_TIME",
                            "LAST_MODIFIED",
                            ],
                        },
                    'host'  : {
                        'trusted'  : [
                            "UUID",
                            "REALM",
                            "SITE",
                            "TYPE",
                            "INDEX",
                            "CHECKSUM",
                            "SYNC_CHECKSUM",
                            "SALT",
                            "CREATE_TIME",
                            "LAST_MODIFIED",
                            ],
                        },
                    }

        # Set realm if given or use own.
        if realm:
            self.realm = realm
        else:
            self.realm = config.realm

        if config.realm:
            if self.realm != config.realm:
                r = backend.get_object(object_type="realm",
                                        name=self.realm)
                if not r:
                    msg = _("Unknown realm '{realm}'.")
                    msg = msg.format(realm=self.realm)
                    raise OTPmeException(msg)
                self.realm_uuid = r.uuid
            else:
                self.realm_uuid = config.realm_uuid

        if object_id:
            self.oid = object_id
            self.realm = object_id.realm
            self.site = object_id.site
        else:
            self.realm = realm
            self.site = site

        # Set our object ID.
        if not self.oid:
            self.set_oid()

        # Make sure we got a valid OID.
        self.oid.verify()

        # Set object config.
        self.object_config = ObjectConfig(self.oid)

        # Set site UUID if we have one.
        if self.site and config.site:
            if self.site != config.site:
                site_oid = oid.get(object_type="site",
                                    realm=self.realm,
                                    name=self.site)
                if not site_oid:
                    msg = _("Unknown site '{site}'.")
                    msg = msg.format(site=self.site)
                    raise OTPmeException(msg)
                site_uuid = backend.get_uuid(site_oid)
                self.site_uuid = site_uuid
            else:
                self.site_uuid = config.site_uuid

    def is_locked(self):
        """ Not available for data objects. """
        return False

    def exists(
        self,
        load_object: bool=True,
        **kwargs,
        ):
        """ Check if object exists. """
        if not load_object:
            return backend.object_exists(self.oid)

        if self.object_config:
            object_exists = backend.object_exists(self.oid)
        else:
            try:
                object_exists = self._load()
            except Exception as e:
                log_msg = _("Failed to read object config: {obj}: {error}", log=True)[1]
                log_msg = log_msg.format(obj=self, error=e)
                logger.critical(log_msg, exc_info=True)
                raise

        if not object_exists:
            return False

        return True

    @object_lock(full_lock=True)
    def add(
        self,
        creator: Union[str,None]=None,
        resolver: Union[str,None]=None,
        extensions: Union[List,None]=None,
        enabled: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        write: bool=True,
        **kwargs,
        ):
        """ Add the object. """
        if extensions is None:
            extensions = []
        if backend.object_exists(self.oid):
            msg = _("{object_type} already exists.")
            msg = msg.format(object_type=f"{self.type[0].upper()}{self.type[1:]}")
            return callback.error(msg, exception=AlreadyExists)
        # Generate object UUID.
        self.uuid = stuff.gen_uuid()
        # Call base class add method. <write> is a named parameter here,
        # so it never reached the base class through **kwargs and asking
        # for write=False wrote the object anyway.
        return super().add(verbose_level=verbose_level,
                            callback=callback,
                            write=write,
                            **kwargs)

    def _get_base_config(self):
        """ Get base object config """
        base_config = {
            'UUID'                      : {
                                            'var_name'      : 'uuid',
                                            'type'          : 'uuid',
                                            'required'      : True,
                                        },

            'TYPE'                      : {
                                            'var_name'      : 'type',
                                            'type'          : str,
                                            'required'      : True,
                                        },

            'REALM'                     : {
                                            'var_name'      : 'realm_uuid',
                                            'type'          : 'uuid',
                                            'required'      : True,
                                        },

            'SITE'                      : {
                                            'var_name'      : 'site_uuid',
                                            'type'          : 'uuid',
                                            'required'      : True,
                                        },

            'INDEX'                     : {
                                            'var_name'      : 'index',
                                            'type'          : dict,
                                            'required'      : False,
                                        },
            'CREATE_TIME'               : {
                                            'var_name'      : 'create_time',
                                            'type'          : int,
                                            'required'      : True,
                                        },

            'LAST_MODIFIED'             : {
                                            'var_name'      : 'last_modified',
                                            'type'          : int,
                                            'required'      : True,
                                        },
            'ORIGIN'                    : {
                                            'var_name'      : 'origin',
                                            'type'          : 'uuid',
                                            'required'      : False,
                                        },
            }
        return base_config

    def is_special_object(self, **kwargs):
        """ Check if object is a base or internal object. """
        return False

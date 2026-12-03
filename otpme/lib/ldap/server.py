# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time
#import errno
import signal
import setproctitle

#from twisted.internet import selectreactor
#selectreactor.install()
#from twisted.internet import pollreactor
#pollreactor.install()

import logging
from twisted.python import log
from twisted.internet import defer
#from twisted.internet import error
#from twisted.python import failure
from zope.interface import implementer
from twisted.python import components
from twisted.python.util import InsensitiveDict
from twisted.internet import protocol

from ldaptor import entry
from ldaptor import interfaces
from ldaptor import attributeset

#from ldaptor import entryhelpers
from ldaptor.protocols.ldap import ldapserver
from ldaptor.protocols.ldap import ldaperrors
from ldaptor.protocols.ldap import ldifprotocol
from ldaptor.protocols.ldap import distinguishedname
from twisted.protocols.tls import TLSMemoryBIOFactory

#from twisted.mail.maildir import _generateMaildirName as tempName
from ldaptor.protocols import pureber
from ldaptor.protocols import pureldap

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import re
from otpme.lib import oid
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import otpme_acl
from otpme.lib import auth_cache
from otpme.lib import connections
from otpme.lib import multiprocessing
from otpme.lib.ldap import schema
from otpme.lib.cache import index_cache
from otpme.lib.cache import search_cache
from otpme.lib.cache import ldap_search_cache
from otpme.lib.cache import index_search_cache
from otpme.lib.classes.otpme_object import get_ldif
from otpme.lib.classes.data_objects.photo import read_photo
from otpme.lib.classes.otpme_object import get_ldif_whitelist_id
from otpme.lib.classes.otpme_object import get_ldif_whitelist_attributes
from otpme.lib.classes.otpme_object import LDIF_NEEDED_ATTRIBUTES
from otpme.lib.classes.otpme_object import get_ldap_verify_acls
from otpme.lib.classes.otpme_object import is_ldif_whitelist_only
from otpme.lib.classes.otpme_object import is_hidden_ldif_attribute
from otpme.lib.classes.otpme_object import get_visible_ldif_attributes
from otpme.lib.classes.otpme_object import get_on_request_attributes
from otpme.lib.backends.file.file import get_oid_from_path
from otpme.lib.backends.file.file import get_config_paths
from otpme.lib.backends.file.file import OBJECTS_DIR

from otpme.lib.exceptions import *

# The tokens we read from the backend, with the time we read them.
# Value and time belong together: with the token kept on the entry and
# only the time shared, the first holder to refresh stamps the time for
# everyone else, and every other holder then keeps its old token for
# good. Shared by UUID also means one read per token and interval for
# the whole process, however many connections bound with it.
auth_token_cache = {}
AUTH_TOKEN_READ_TIMEOUT = 5
# Whether a token may still come in through a client, by (token UUID,
# client name), with the time we read it. See get_access_entry().
auth_access_cache = {}

ldap_cache = {}
ldap_query_cache = {}

uuid_to_oid = {}
user_ldif_cache = {}
global_ldif_cache = {}
ldif_settings_cache = {}
# The settings_id a token had last. Not cleared with the settings.
ldif_settings_ids = {}

# The state of the shared outdated objects dict we acted on. See
# sync_outdated_objects().
outdated_counter = None
outdated_time = None

# Search bases we resolved. See LDIFTreeEntry.lookup().
lookup_cache = {}

# How well our caches do. See count_cache() and log_cache_stats().
cache_stats = {}
cache_stats_time = 0
# Seconds between two lines of cache statistics.
CACHE_STATS_INTERVAL = 30

# Resolving the LDIF settings of a token means loading the token and our
# site, and update_ldif_settings() runs for every entry a search builds. So
# cache them for a moment. A changed config parameter takes effect with
# a delay of up to this many seconds.
LDIF_SETTINGS_CACHE_TIME = 30

# Cached LDIF data and the entries built from it have no age of their
# own. What keeps them right is outdate_ldap_object(): a changed object
# names itself, and sync_outdated_objects() drops exactly its entries at
# the start of the next request. Verifying a checksum on top of that was
# one index query per object, which a search returning thousands of them
# cannot afford -- and it only ever confirmed what we already knew.

# How long a search result stays in the cache the ldapd processes share.
# Also the expiry of the redis keys, so nobody has to clean up after a
# process that went away.
#
# The resolved search bases get the same span, locally and shared: an
# entry we take over from a sibling would otherwise be too old for us
# right away and we would fetch it again on every request. What keeps
# this correct is not the time but outdate_ldap_object(), which drops
# the entry of an object that moved.
#
# Set from the "ldap_shared_cache_time" config parameter when ldapd
# starts, before it forks its workers, see LdapDaemon._run().
SHARED_QUERY_CACHE_TIME = 3600
shared_query_cache_time = SHARED_QUERY_CACHE_TIME

def set_shared_cache_time(cache_time):
    """ Set how long the ldapd processes trust a cached search. """
    global shared_query_cache_time
    shared_query_cache_time = int(cache_time)

# Whether the processes share anything at all: their search results and
# the search bases they resolved. Set from the "ldap_shared_cache" config
# parameter when ldapd starts, before it forks its workers, see
# LdapDaemon._run().
shared_cache_enabled = True

def set_shared_cache(enabled):
    """ Turn the caches the ldapd processes share on or off. """
    global shared_cache_enabled
    shared_cache_enabled = bool(enabled)

# Whether ldap caches are enabled.
ldap_cache_enabled = True

def set_cache(enabled):
    """ Turn the caches of the ldapd processes on or off. """
    global ldap_cache_enabled
    ldap_cache_enabled = bool(enabled)

LDAP_CLIENT_NAME = "LDAP"
LDAP_ACCESSGROUP = "LDAP"

# Where we publish our schema. The root DSE points a client here, the
# lookup of that DN is a special case and so is the search on it, so the
# four of them have to agree on the spelling.
SUBSCHEMA_DN = "cn=Subschema"

# Encoded search results we keep per entry. The key is the attribute
# list of the request, so it is the client that decides how many there
# are. A handful covers what an application asks for; past that we
# encode again rather than let one entry grow without an end.
MAX_ENTRY_PAYLOADS = 8

# Attributes that say something about the server rather than about the
# object they hang on. No object stores them, get_object() adds them to
# an entry when a search names them, and "+" is the request for all of
# them.
OPERATIONAL_ATTRIBUTES = [
                    'subschemaSubentry',
                    ]

REGISTER_BEFORE = []
REGISTER_AFTER = [
                "otpme.lib.ldap.schema",
                "otpme.lib.classes.client",
                "otpme.lib.classes.accessgroup",
                ]

def register():
    register_config()
    register_config_parameters()

def register_config():
    """ Register config stuff. """
    # Register LDAP base client.
    config.register_config_var("ldap_client_name", str, LDAP_CLIENT_NAME)
    config.register_config_var("ldap_access_group", str, LDAP_ACCESSGROUP)
    config.register_base_object("accessgroup",  LDAP_ACCESSGROUP)
    client_attrs = {'access_group':LDAP_ACCESSGROUP}
    config.register_base_object(object_type="client",
                            name=config.ldap_client_name,
                            attributes=client_attrs)

def register_config_parameters():
    """ Register config parameters. """
    # Whether ldapd verifies the ACLs of the objects it hands out to a
    # token (see LDIFTreeEntry.ldap_verify_acls()). Resolved through the
    # tokens inheritance chain (token -> user -> unit -> site), so it can
    # be turned off for a single service token without opening up the
    # whole site. admin_only: switching it off lets the token find every
    # object, which is nothing an ACL on the token itself should be able
    # to decide. The attributes it gets then are those of the whitelist
    # (see otpme_object.is_ldif_whitelist_only()).
    config.register_config_parameter(name="ldap_verify_acls",
                                    ctype=bool,
                                    default_value=True,
                                    admin_only=True,
                                    object_types=[
                                                'site',
                                                'unit',
                                                'user',
                                                'token',
                                                ])
    # Attributes we only hand out when the search asked for them by
    # name. A client that requests all attributes (SOGo does that on
    # every address book search) would otherwise pull the photos of
    # every hit over the wire and into our caches. RFC 4511 (4.5.1.8)
    # makes no promise that a "*" search returns every user attribute:
    # it tells client implementors that attributes can be missing "due
    # to access controls or other restrictions".
    def on_request_attributes_setter(attributes, **kwargs):
        if isinstance(attributes, str):
            attributes = attributes.split(",")
        _attributes = []
        for x_attr in attributes:
            x_attr = x_attr.strip()
            if not x_attr:
                continue
            if x_attr in _attributes:
                continue
            _attributes.append(x_attr)
        return _attributes
    # No default_value: that would be written into every new site, and
    # unset is meant to hold nothing back.
    config.register_config_parameter(name="ldap_on_request_attributes",
                                    ctype=list,
                                    warn_if_exists=True,
                                    allow_empty=True,
                                    setter=on_request_attributes_setter,
                                    object_types=[
                                                'site',
                                                'unit',
                                                'user',
                                                'token',
                                                ])

def create_listen_socket(address, port, reuse_port=True):
    """ Get a socket to listen on.

    We build it ourselves instead of leaving that to twisted because of
    SO_REUSEPORT: it lets several processes bind the same address and
    port, and the kernel spreads the connections over them. That is how
    ldapd runs on more than one core, see LdapDaemon.

    Made outside of LDAPServer on purpose: creating one of those
    registers an adapter and builds the root entry, and whoever binds
    the socket (the parent, while it still has the privileges) is not
    the one who serves it.
    """
    import socket
    addr_info = socket.getaddrinfo(address, port,
                                type=socket.SOCK_STREAM,
                                flags=socket.AI_PASSIVE)
    if not addr_info:
        msg = _("Cannot listen on address: {address}")
        msg = msg.format(address=address)
        raise OTPmeException(msg)
    family, socket_type, proto, _canonname, sockaddr = addr_info[0]
    listen_socket = socket.socket(family, socket_type, proto)
    listen_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if reuse_port:
        listen_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    listen_socket.bind(sockaddr)
    listen_socket.listen(config.socket_backlog)
    # adoptStreamPort() wants a non blocking socket.
    listen_socket.setblocking(False)
    return listen_socket

def is_active(otpme_object):
    """ Whether a token or a user may be used. Not by its "enabled": that
    disables and writes the object when its auto disable time is over, and
    a search must not write. """
    if otpme_object.template_object:
        return False
    if not otpme_object._enabled:
        return False
    if not otpme_object.auto_disable:
        return True
    if otpme_object.auto_disable_start_time == 0:
        return True
    if otpme_object.is_special_object():
        return True
    return time.time() < otpme_object.get_auto_disable_time()

def is_user_active(user, unit):
    """ Whether the user, who is in the unit, may be logged in. As authd
    decides it, see AuthHandler: who it lets in has to be let read. """
    if user.allow_disabled_login:
        return True
    if not is_active(user):
        return False
    if unit is not None and is_active(unit):
        return True
    return user.is_admin()

def get_auth_token_entry(token_uuid):
    """ Get a token as we hold it: the token, whether it, its user and the
    unit of the user are active, and the OIDs of the user and the unit.

    Reading it is a backend query, and a search asks for it more than
    once, so we keep it for AUTH_TOKEN_READ_TIMEOUT seconds. Only from
    when it was read: using it must not make it any younger. That long a
    token that was disabled still reads. Nobody tells us about a changed
    token, it is no LDAP object. Its user is one and the unit as well,
    see drop_cached_objects(). """
    global auth_token_cache
    now = time.time()
    cache_entry = auth_token_cache.get(token_uuid)
    if cache_entry is not None:
        if now - cache_entry['time'] < AUTH_TOKEN_READ_TIMEOUT:
            return cache_entry
    auth_token = backend.get_object(uuid=token_uuid)
    active = False
    allow_disabled_login = False
    read_oids = set()
    if auth_token is not None:
        user = backend.get_object(object_type="user",
                                uuid=auth_token.owner_uuid)
        if user is not None:
            read_oids.add(user.oid.read_oid)
            unit = backend.get_object(object_type="unit",
                                    uuid=user.unit_uuid)
            if unit is not None:
                read_oids.add(unit.oid.read_oid)
            active = is_active(auth_token) and is_user_active(user, unit)
            allow_disabled_login = bool(user.allow_disabled_login)
    cache_entry = {
                'token'     : auth_token,
                'active'    : active,
                'time'      : now,
                'read_oids' : read_oids,
                'allow_disabled_login' : allow_disabled_login,
                }
    auth_token_cache[token_uuid] = cache_entry
    return cache_entry

def get_access_entry(token_uuid, client_name):
    """ Whether the token may still come in through the client: as authd
    decides it at the bind, see AuthHandler.check_client(),
    check_accessgroup() and verify_token(). The client and its access
    group must exist and be enabled, unless the user may log in when
    disabled, and the token must be assigned to the group.

    A connection can stay open for days, and the bind was the only time
    this was asked. A client or an access group that was disabled or
    deleted, or a token taken out of the group, read on for as long as
    the connection lived.

    Kept for AUTH_TOKEN_READ_TIMEOUT seconds from when it was read, like
    the token. Clients and access groups are no LDAP objects, so nobody
    tells us about a change. """
    global auth_access_cache
    now = time.time()
    cache_key = (token_uuid, client_name)
    cache_entry = auth_access_cache.get(cache_key)
    if cache_entry is not None:
        if now - cache_entry['time'] < AUTH_TOKEN_READ_TIMEOUT:
            return cache_entry
    token_entry = get_auth_token_entry(token_uuid)
    allow_disabled_login = token_entry['allow_disabled_login']
    allowed = False
    client = backend.get_object(object_type="client",
                                realm=config.realm,
                                site=config.site,
                                name=client_name)
    access_group = None
    if client is not None and client.access_group:
        if allow_disabled_login or is_active(client):
            access_group = backend.get_object(object_type="accessgroup",
                                            realm=config.realm,
                                            site=config.site,
                                            name=client.access_group)
    if access_group is not None:
        if allow_disabled_login or is_active(access_group):
            # As authd: access to the SSO access group is not inherited,
            # see AuthHandler.verify_token().
            check_parent_groups = True
            master_group = access_group.get_master_group()
            if master_group:
                if master_group.name == config.sso_access_group:
                    check_parent_groups = False
            if access_group.is_assigned_token(token_uuid,
                                    check_parent_groups=check_parent_groups):
                allowed = True
    cache_entry = {
                'allowed'   : allowed,
                'time'      : now,
                }
    auth_access_cache[cache_key] = cache_entry
    return cache_entry

def clear_caches():
    global ldap_cache
    global uuid_to_oid
    global lookup_cache
    global user_ldif_cache
    global ldap_query_cache
    global auth_token_cache
    global auth_access_cache
    global global_ldif_cache
    global ldif_settings_cache
    ldap_cache.clear()
    uuid_to_oid.clear()
    lookup_cache.clear()
    user_ldif_cache.clear()
    ldap_query_cache.clear()
    auth_token_cache.clear()
    auth_access_cache.clear()
    global_ldif_cache.clear()
    ldif_settings_cache.clear()
    ldap_search_cache.invalidate()

def drop_cached_objects(read_oids):
    """ Remove the given objects from our entry caches. """
    global ldap_cache
    global uuid_to_oid
    global lookup_cache
    global user_ldif_cache
    global global_ldif_cache
    for x_oid in read_oids:
        global_ldif_cache.pop(x_oid, None)
        for x_token_id in list(user_ldif_cache):
            user_ldif_cache[x_token_id].pop(x_oid, None)
        for x_token_id in list(ldap_cache):
            for x_client in list(ldap_cache[x_token_id]):
                ldap_cache[x_token_id][x_client].pop(x_oid, None)
    # A renamed object keeps its UUID but gets a new OID, so a stale
    # entry here would send get_object() looking for something that does
    # not exist anymore.
    for x_uuid in list(uuid_to_oid):
        if uuid_to_oid[x_uuid] not in read_oids:
            continue
        uuid_to_oid.pop(x_uuid, None)
    # Same for a search base that moved: its DN would still point at the
    # directory it used to live in.
    for x_dn in list(lookup_cache):
        if lookup_cache[x_dn]['read_oid'] not in read_oids:
            continue
        lookup_cache.pop(x_dn, None)
    # The user of a token we hold may have been disabled, or the unit of
    # the user. Without this it would read on for AUTH_TOKEN_READ_TIMEOUT.
    for x_uuid, x_entry in list(auth_token_cache.items()):
        if x_entry['read_oids'].isdisjoint(read_oids):
            continue
        auth_token_cache.pop(x_uuid, None)

def drop_cached_token(token_uuid):
    """ Remove what we hold for a token whose settings changed. It would
    not be found anymore (see get_cache_token_id()) and stay for nothing. """
    if token_uuid is None:
        token_uuid = "no-token"
    prefix = f"{token_uuid}|"
    for x_cache in (ldap_cache, user_ldif_cache, ldap_query_cache):
        for x_token_id in list(x_cache):
            if x_token_id.startswith(prefix):
                x_cache.pop(x_token_id, None)

def sync_outdated_objects():
    """ Drop the objects that changed in the meantime from our caches.

    Runs once per request, not per object: asking for the counter is a
    roundtrip to the shared dict, and only a change makes us read the
    objects themselves. See backend.outdate_ldap_object().
    """
    global outdated_counter
    global outdated_time
    global ldap_query_cache
    global ldif_settings_cache
    # Runs once per request, so this is where we get around to it.
    #log_cache_stats()
    # Before the counter: an object that changes while we read must not
    # look older than the point we say we are up to date with.
    now = time.monotonic()
    counter = backend.get_ldap_outdated_counter()
    if counter is None:
        return
    if counter == outdated_counter:
        return
    try:
        outdated_objects, pruned = backend.get_ldap_outdated_objects()
    except Exception as e:
        log_msg = _("Failed to get outdated LDAP objects: {error}", log=True)[1]
        log_msg = log_msg.format(error=e)
        config.logger.warning(log_msg)
        return

    if outdated_time is None:
        # Our first look. Our caches are empty, so there is nothing to
        # drop and everything up to now does not concern us.
        pass
    elif pruned is not None and outdated_time < pruned:
        # We fell behind further than the dict reaches back, so we
        # cannot know what we missed.
        log_msg = _("Missed LDAP cache updates, clearing all caches.", log=True)[1]
        config.logger.warning(log_msg)
        clear_caches()
    else:
        read_oids = set()
        for x_oid in outdated_objects:
            x_time = outdated_objects[x_oid]
            if x_time is None:
                continue
            if x_time <= outdated_time:
                continue
            read_oids.add(x_oid)
        # The entries are filtered by what the ACL groups grant, and the
        # objects they are on do not change with them. Without this a
        # removed view:attribute went on being handed out.
        if [x for x in read_oids if x.startswith("aclgroup|")]:
            clear_caches()
        elif read_oids:
            drop_cached_objects(read_oids)
            # These are keyed by the search, not by object, so we cannot
            # tell which of them the changed objects belong to.
            ldap_query_cache.clear()
            ldif_settings_cache.clear()

    outdated_counter = counter
    outdated_time = now

def get_ldif_settings(auth_token_uuid):
    """ Get the LDIF settings that apply to the given token.

    Takes the UUID, not the token: without a cache hit we do not even
    have to load the token object.
    """
    global ldif_settings_cache
    now = time.time()
    try:
        cache_entry = ldif_settings_cache[auth_token_uuid]
    except KeyError:
        cache_entry = None
    if cache_entry is not None:
        cache_age = now - cache_entry['time']
        if cache_age < LDIF_SETTINGS_CACHE_TIME:
            return cache_entry
    auth_token = None
    if auth_token_uuid:
        auth_token = backend.get_object(uuid=auth_token_uuid)
    # A set: it is asked for every attribute of every object. In lower
    # case, LDAP attribute names are case insensitive.
    whitelist_attributes = [x.lower() for x in
                    get_ldif_whitelist_attributes(auth_token=auth_token)]
    whitelist_attributes = frozenset(whitelist_attributes).union(LDIF_NEEDED_ATTRIBUTES)
    # Everything the entries we build depend on, besides the token
    # itself: the whitelist, the roles of the token and what it gets
    # only on request. Part of every cache key, see get_cache_token_id().
    settings_id = get_ldif_whitelist_id(whitelist=whitelist_attributes)
    # The entries are filtered by what the roles of the token may see, and
    # the objects do not change with the roles. As part of the key and not
    # by clearing the caches when a role changes: every new user changes
    # REALM_USER, and the roles of the other tokens stay the same.
    if auth_token:
        token_roles = auth_token.get_roles(return_type="uuid", recursive=True)
        settings_id = f"{settings_id}!{','.join(sorted(token_roles))}"
    # What is held back is not in the entries either. Not part of it, the
    # entries from before a change were handed out for good.
    on_request_attributes = get_on_request_attributes(auth_token=auth_token)
    if on_request_attributes:
        settings_id = f"{settings_id}?{','.join(sorted(on_request_attributes))}"
    if ldif_settings_ids.get(auth_token_uuid, settings_id) != settings_id:
        drop_cached_token(auth_token_uuid)
    ldif_settings_ids[auth_token_uuid] = settings_id
    cache_entry = {
        'time'                  : now,
        'whitelist_attributes'  : whitelist_attributes,
        'settings_id'           : settings_id,
        'on_request_attributes' : on_request_attributes,
        }
    ldif_settings_cache[auth_token_uuid] = cache_entry
    return cache_entry

def get_ldif_attributes(attributes):
    """ Get the attributes an LDAP search asked for.

    Returns None if the client wants them all, else the attributes to
    build. "dn" and "objectClass" are always included: get_ldif() only
    renders the DN line when objectClass is asked for, and the search
    reads the DN back out of the rendered LDIF. That also means a "+"
    request gets objectClass along with the operational attributes it
    asked for -- without it the entry we build has no DN at all. The one
    exception is "1.1", which asks for the DN alone and so gets a list
    of just "dn": get_ldif() renders that without an objectClass.

    What comes out of here is also part of the cache keys of a search
    (see get_ldif_attributes_id() and _search()), so what is changed
    here does not only decide which attributes get built -- it decides
    which cached entries a search finds.

    ldaptor hands us the list from the search request as bytes (see
    RFC 4511: no attributes means all user attributes, "*" all user
    attributes, "+" the operational ones, "1.1" none).
    """
    if not attributes:
        return None
    _attributes = []
    no_attributes = False
    all_user_attributes = False
    for x_attr in attributes:
        if isinstance(x_attr, bytes):
            x_attr = x_attr.decode()
        if x_attr == "*":
            all_user_attributes = True
            continue
        if x_attr == "+":
            # Every operational attribute we have. Naming them turns
            # this into an ordinary request for those attributes, which
            # is what get_object() acts on.
            _attributes += OPERATIONAL_ATTRIBUTES
            continue
        if x_attr == "1.1":
            no_attributes = True
            continue
        _attributes.append(x_attr)
    if no_attributes and not _attributes and not all_user_attributes:
        # RFC 4511: "1.1" on its own asks for the DN and nothing else,
        # and next to other attributes it is ignored. Asking for "dn" is
        # how we say that -- get_object() then drops everything else
        # before it renders or verifies an ACL for any of it.
        return ("dn",)
    if all_user_attributes:
        if not _attributes:
            return None
        # "* +" is one request for both halves, and there is no way to
        # write "everything the object has" as a list of names. So "*"
        # stays in it and get_object() reads it as what it is.
        _attributes.append("*")
    if not _attributes:
        return None
    _attributes.append("dn")
    _attributes.append("objectClass")
    return tuple(sorted(set(_attributes)))

def get_ldif_attributes_id(attributes):
    """ Get a stable ID of the requested attributes, for cache keys. """
    if attributes is None:
        return "all"
    return ",".join(attributes)

def count_cache(cache_name, hit):
    """ Note down whether one of our caches had what we wanted.

    The calls to this are commented out. Uncomment them (and the
    log_cache_stats() call in sync_outdated_objects()) to get the hit
    rates of every cache into the log again.
    """
    global cache_stats
    try:
        counters = cache_stats[cache_name]
    except KeyError:
        counters = {'hit':0, 'miss':0}
        cache_stats[cache_name] = counters
    if hit:
        counters['hit'] += 1
    else:
        counters['miss'] += 1

def log_cache_stats():
    """ Log how well our caches did since we last said so.

    Counting is cheap, and without it there is no way to tell a cache
    that does not help from one that is not asked. With several ldapd
    processes every one of them keeps its own caches, so every one of
    them writes its own line.
    """
    global cache_stats
    global cache_stats_time
    now = time.time()
    if not cache_stats_time:
        cache_stats_time = now
        return
    if now - cache_stats_time < CACHE_STATS_INTERVAL:
        return
    cache_stats_time = now
    if not cache_stats:
        return
    stats = []
    for x_name in sorted(cache_stats):
        x_hit = cache_stats[x_name]['hit']
        x_miss = cache_stats[x_name]['miss']
        x_total = x_hit + x_miss
        if not x_total:
            continue
        x_rate = x_hit / x_total * 100
        stats.append(f"{x_name}={x_rate:.0f}% ({x_hit}/{x_total})")
    cache_stats.clear()
    if not stats:
        return
    log_msg = _("LDAP cache hits: {stats}", log=True)[1]
    log_msg = log_msg.format(stats=" ".join(stats))
    config.logger.info(log_msg)

def split_client_dn(object_dn):
    """ Get the OTPme client out of a DN, and the DN without it.

    A client picks its accessgroup by putting a "dc=" of its own left of
    the realm, which is what get_ldif() inserts as the fake DC. Which
    object a DN means does not depend on that part, so everything we
    cache by DN is cached under the DN without it -- otherwise the same
    object would sit in the cache once per client, and invalidating it
    would mean knowing every client there is.

    Returns the client, the DN without it and the realm.
    """
    realm = None
    client = None
    dn_parts = object_dn.split(",")
    realm_parts = []
    for x_part in reversed(dn_parts):
        if not x_part.startswith("dc="):
            continue
        if realm:
            # Left of the realm, so this one names a client.
            client = x_part.split("=")[1]
            continue
        realm_parts.insert(0, re.sub('^dc=', '', x_part))
        x_realm = ".".join(realm_parts)
        if x_realm == config.realm:
            realm = x_realm
    real_dn = object_dn
    if client:
        real_dn = ",".join(x for x in dn_parts if x != f"dc={client}")
    return client, real_dn, realm

def get_lookup_cache(object_dn):
    """ Get what we know about a search base we resolved before.

    ldaptor resolves the base of every request, and doing that means an
    "ldif:dn" search over all object types plus get_oid() plus
    get_config_paths(). Three backend queries to answer the same
    question every time, because the base of a client hardly ever
    changes.
    """
    global lookup_cache
    try:
        cache_entry = lookup_cache[object_dn]
    except KeyError:
        cache_entry = None
    if cache_entry is not None:
        age = time.time() - cache_entry['time']
        if age < shared_query_cache_time:
            #count_cache("base", True)
            return cache_entry
    # Nothing of ours, so ask what our siblings resolved.
    cache_entry = get_shared_lookup_cache(object_dn)
    if cache_entry is None:
        #count_cache("base", False)
        return
    # Keep it here as well, so next time we do not have to ask.
    lookup_cache[object_dn] = cache_entry
    #count_cache("base", True)
    return cache_entry

def update_lookup_cache(object_dn, config_dir, object_id):
    """ Remember a DN we resolved.

    Keyed by the DN without the client part, see split_client_dn(). No
    client in here either: it belongs to the request, and our caller
    reads it from the DN it was asked for.
    """
    global lookup_cache
    cache_entry = {
                'time'          : time.time(),
                'config_dir'    : config_dir,
                'read_oid'      : object_id.read_oid,
                }
    lookup_cache[object_dn] = cache_entry
    update_shared_lookup_cache(object_dn, cache_entry)

def get_shared_lookup_key(object_dn):
    """ Get the key a resolved DN is stored under.

    From the backend, so what we write and what outdate_ldap_lookup()
    drops cannot drift apart.
    """
    return backend.get_ldap_lookup_key(object_dn)

def get_shared_lookup_cache(object_dn):
    """ Get a search base another ldapd process resolved. """
    if not shared_cache_enabled:
        return
    try:
        cache_entry = multiprocessing.ldap_shared_lookups[get_shared_lookup_key(object_dn)]
    except KeyError:
        return
    except Exception as e:
        log_msg = _("Failed to read shared LDAP lookups: {error}", log=True)[1]
        log_msg = log_msg.format(error=e)
        config.logger.warning(log_msg)
        return
    if not cache_entry:
        return
    age = time.time() - cache_entry['time']
    if age >= shared_query_cache_time:
        return
    return cache_entry

def update_shared_lookup_cache(object_dn, cache_entry):
    """ Hand a resolved search base to the other ldapd processes. """
    if not shared_cache_enabled:
        return
    try:
        multiprocessing.ldap_shared_lookups.add(get_shared_lookup_key(object_dn),
                                            cache_entry,
                                            expire=shared_query_cache_time)
    except Exception as e:
        log_msg = _("Failed to write shared LDAP lookups: {error}", log=True)[1]
        log_msg = log_msg.format(error=e)
        config.logger.warning(log_msg)

def get_cache_token_id(auth_token, settings_id, attributes_id, verify_acls):
    """ Get the token part of our cache keys.

    The LDIF we cache is filtered by the tokens ACLs, by its LDIF
    settings (<settings_id>: the whitelist in effect for it, its roles
    and what it gets only on request, see get_ldif_settings()) and by
    the attributes the search asked for, so all of it belongs into the
    key: after a change of "ldif_whitelist_attributes" the entries built
    with the old list must not be found anymore, and a search for a few
    attributes must not be answered from an entry built for another set.

    verify_acls is part of it as well. We cache what a search would
    build, and that is not the same thing with the ACL check on as it is
    with it off, so turning "ldap_verify_acls" back on must not find the
    entries we built without it.

    Without a token they all share one key. That happens for the search
    base of every request: ldaptor looks it up before it knows the bind,
    so it gets built without one (see LDIFTreeEntry.lookup() and
    OTPmeLDAPServer._cbSearchGotBase()). There are no ACLs to filter by
    then, so what we build is the same for everyone.
    """
    if auth_token is None:
        token_uuid = "no-token"
    else:
        token_uuid = auth_token.uuid
    return f"{token_uuid}|{settings_id}|{attributes_id}|{verify_acls}"

def copy_ldif_data(object_data):
    """ Get a private copy of cached object data.

    Our callers only modify the LDIF: get_object() drops the attributes
    the search must not see and get_ldif() sorts the objectClass values
    in place. So copying the LDIF (and its value lists) is enough, and
    way cheaper than a copy.deepcopy() of the whole thing for every
    object of a search that returns thousands of them.
    """
    object_data = dict(object_data)
    object_ldif = object_data['ldif']
    if isinstance(object_ldif, dict):
        object_ldif = {x:list(object_ldif[x]) for x in object_ldif}
    else:
        object_ldif = list(object_ldif)
    object_data['ldif'] = object_ldif
    return object_data

def get_entry_attributes(ldap_entry):
    """ Get the attributes of an entry, as the LDIF of the object has
    them.

    Not items() of the class ldaptor gives us: that one pulls
    objectClass to the front, sorts the attribute names and sorts the
    values of every single attribute, for every entry of every search.
    It also costs, but the reason is a different one -- what it hands
    out is not the LDIF of the object anymore, so a search and
    "otpme-user show_ldif" disagree.

    Taking the values out of the entry instead does not work either.
    They live in a set there, so their order is the hash order, and
    Python seeds string hashing per process: the same search would
    answer differently depending on which of our workers took it, and a
    client that reads the first mail address as the primary one would
    get a different one every time. Hence ldif_values, filled while the
    LDIF is parsed, see LDIFTreeEntry._load().
    """
    ldif_values = getattr(ldap_entry, "ldif_values", None)
    if not ldif_values:
        return ldap_entry.items()
    return [(x_attr, ldif_values[x_attr]) for x_attr in ldif_values]

def get_object_acls(object_id):
    """ Get the raw ACLs of a single object.

    Without an ACL filter: we already know the object, we are only
    after the ACLs it carries.
    """
    result = backend.search(object_type=object_id.object_type,
                            attribute="read_oid",
                            value=object_id.read_oid,
                            return_raw_acls=True,
                            return_attributes=['read_oid'])
    acls = result['acls']
    for x_uuid in acls:
        return acls[x_uuid]
    return []

def get_ldap_cache(auth_token, settings_id, attributes_id, verify_acls,
    client, object_id):
    """ Get cached entry.

    No age check and no checksum: an object that changed takes its
    entries with it the moment we hear about it, see
    sync_outdated_objects() and drop_cached_objects(). Asking the
    backend for the checksum instead was one index query per object of
    a search, which is what made a search go slow again once the entries
    were old enough.
    """
    global ldap_cache
    if not ldap_cache_enabled:
        return
    token_id = get_cache_token_id(auth_token, settings_id, attributes_id,
                                verify_acls)
    read_oid = object_id.read_oid
    try:
        cache_entry = ldap_cache[token_id][client][read_oid]['ENTRY']
    except KeyError:
        #count_cache("entry", False)
        return
    ldap_cache[token_id][client][read_oid]['TIME'] = time.time()
    #count_cache("entry", True)
    return cache_entry

def update_ldap_cache(auth_token, settings_id, attributes_id, verify_acls,
    client, object_id, ldap_entry, checksum):
    """ Add cache entry. """
    global ldap_cache
    if not ldap_cache_enabled:
        return
    token_id = get_cache_token_id(auth_token, settings_id, attributes_id,
                                verify_acls)
    read_oid = object_id.read_oid
    if token_id not in ldap_cache:
        ldap_cache[token_id] = {}
    if client not in ldap_cache[token_id]:
        ldap_cache[token_id][client] = {}
    if read_oid not in ldap_cache[token_id][client]:
        ldap_cache[token_id][client][read_oid] = {}
    ldap_cache[token_id][client][read_oid]['TIME'] = time.time()
    ldap_cache[token_id][client][read_oid]['ENTRY'] = ldap_entry
    ldap_cache[token_id][client][read_oid]['CHECKSUM'] = checksum

def get_ldap_search_cache(auth_token, settings_id, attributes_id, verify_acls,
    client, cache_key):
    """ Get cached entry.

    No age check: what a search finds depends on the objects and on
    nothing else, and a changed object empties this cache before we
    answer anything from it, see sync_outdated_objects(). An age on top
    of that only meant running every cached search again every few
    minutes although nothing had changed -- and it did not bound the
    memory either, an entry too old is not dropped, it is rebuilt and
    written over.
    """
    global ldap_query_cache
    if not ldap_cache_enabled:
        return
    token_id = get_cache_token_id(auth_token, settings_id, attributes_id,
                                verify_acls)
    try:
        cache_entry = ldap_query_cache[token_id][client][cache_key]['entries']
    except KeyError:
        #count_cache("query", False)
        return
    #cache_entry = copy.deepcopy(cache_entry)
    #count_cache("query", True)
    return cache_entry

def update_ldap_search_cache(auth_token, settings_id, attributes_id,
    verify_acls, client, cache_key, entries):
    """ Add cache entry. """
    global ldap_query_cache
    if not ldap_cache_enabled:
        return
    token_id = get_cache_token_id(auth_token, settings_id, attributes_id,
                                verify_acls)
    if not token_id in ldap_query_cache:
        ldap_query_cache[token_id] = {}
    if client not in ldap_query_cache[token_id]:
        ldap_query_cache[token_id][client] = {}
    if cache_key not in ldap_query_cache[token_id][client]:
        ldap_query_cache[token_id][client][cache_key] = {}
    ldap_query_cache[token_id][client][cache_key]['entries'] = entries

def get_shared_query_key(auth_token, settings_id, attributes_id, verify_acls,
    client, cache_key):
    """ Get the key a search is stored under for all ldapd processes.

    Hashed, because the readable form is the base DN plus the whole
    search filter. That gets long, and memcached refuses a key over 250
    bytes or one with a space in it -- and a filter can easily have
    both.
    """
    token_id = get_cache_token_id(auth_token, settings_id, attributes_id,
                                verify_acls)
    return stuff.gen_sha256(f"{token_id}|{client}|{cache_key}")

def get_shared_search_cache(auth_token, settings_id, attributes_id,
    verify_acls, client, cache_key):
    """ Get a search another ldapd process already did.

    Returns the UUIDs it found, or None. The entries themselves are not
    in there: they carry ldaptor objects, and those do not survive
    serialization -- an LDAPAttributeSet comes back empty without
    saying so. What we do share is the data a search brings along
    anyway, so whoever gets a hit here can build the entries without
    touching the backend at all.
    """
    global uuid_to_oid
    global global_ldif_cache
    if not shared_cache_enabled:
        return
    shared_key = get_shared_query_key(auth_token, settings_id, attributes_id,
                                    verify_acls, client, cache_key)
    try:
        cache_entry = multiprocessing.ldap_shared_queries[shared_key]
    except KeyError:
        return
    except Exception as e:
        log_msg = _("Failed to read shared LDAP queries: {error}", log=True)[1]
        log_msg = log_msg.format(error=e)
        config.logger.warning(log_msg)
        return
    if not cache_entry:
        return
    cache_age = time.time() - cache_entry['time']
    if cache_age >= shared_query_cache_time:
        return

    # Take the object data over. Without it get_object() would go and
    # ask the backend for every single object of the result, which is
    # worse than the one search we just saved.
    now = time.time()
    objects = cache_entry['objects']
    for x_oid in objects:
        x_data = objects[x_oid]
        global_ldif_cache[x_oid] = {'time':now, 'data':x_data}
        uuid_to_oid[x_data['uuid']] = x_oid
    return cache_entry['uuids']

def update_shared_search_cache(auth_token, settings_id, attributes_id,
    verify_acls, client, cache_key, uuids):
    """ Hand our search over to the other ldapd processes. """
    global uuid_to_oid
    global global_ldif_cache
    if not shared_cache_enabled:
        return
    objects = {}
    for x_uuid in uuids:
        try:
            x_oid = uuid_to_oid[x_uuid]
            objects[x_oid] = global_ldif_cache[x_oid]['data']
        except KeyError:
            # Whatever we cannot hand over completely we leave out, so
            # nobody gets a result with holes in it.
            return
    cache_entry = {
                'time'      : time.time(),
                'uuids'     : list(uuids),
                'objects'   : objects,
                }
    shared_key = get_shared_query_key(auth_token, settings_id, attributes_id,
                                    verify_acls, client, cache_key)
    try:
        # With an expiry, so a process that goes away leaves nothing
        # behind that anyone has to clean up.
        multiprocessing.ldap_shared_queries.add(shared_key, cache_entry,
                                            expire=shared_query_cache_time)
    except Exception as e:
        log_msg = _("Failed to write shared LDAP queries: {error}", log=True)[1]
        log_msg = log_msg.format(error=e)
        config.logger.warning(log_msg)

class CachedSearchResultEntry(pureber.BERBase):
    """ A search result entry we encoded before.

    ldaptor wraps whatever we hand to reply() into an LDAPMessage and
    calls toWire() on it, and that message is a BER sequence of the
    request ID and us. So returning the bytes we kept gives byte for
    byte what encoding the entry again would, without us having to know
    the request ID to build the envelope ourselves.
    """
    def __init__(self, wire):
        self.wire = wire

    def toWire(self):
        return self.wire

    def __repr__(self):
        return f"{self.__class__.__name__}(<{len(self.wire)} bytes>)"

class LDIFTreeEntryContainsMultipleEntries(Exception):
    """LDIFTree entry contains multiple LDIF entries."""

class LDIFTreeEntryContainsNoEntries(Exception):
    """LDIFTree entry does not contain a valid LDIF entry."""

class StoreParsedLDIF(ldifprotocol.LDIF):
    # Allow bigger jpgPhoto.
    MAX_LENGTH = 1024000000
    def __init__(self):
        self.done = False
        self.seen = []
        # The attributes as the LDIF has them, per entry. What the
        # parser hands to gotEntry() carries its values in a set, so by
        # then their order is the hash order and gone.
        self.seen_values = []

    def state_IN_ENTRY(self, line):
        # An empty line ends the entry, and right after it the parser
        # drops self.data. Take the order while it is still there.
        if line == b"":
            if self.data is not None:
                self.seen_values.append(dict(self.data))
        return ldifprotocol.LDIF.state_IN_ENTRY(self, line)

    def gotEntry(self, obj):
        self.seen.append(obj)

    def connectionLost(self, reason):
        self.done = True

@implementer(interfaces.IConnectedLDAPEntry)
class LDIFTreeEntry(entry.BaseLDAPEntry,
                    #entry.EditableLDAPEntry,
                    #entryhelpers.DiffTreeMixin,
                    #entryhelpers.SubtreeFromChildrenMixin,
                    #entryhelpers.MatchMixin,
                    #entryhelpers.SearchByTreeWalkingMixin,
    ):
    """ Class that adds LDAP support to OTPme using twisted ldaptor. """

    def __init__(self, path, dn=None, auth_token=None, client=None,
        attributes=None, object_data=None, verify_acls=None,
        object_id=None, *a, **kw):
        if dn is None:
            dn = ''

        self.logger = config.logger
        self.auth_token_uuid = None
        # Without a path we resolve it from the OID when we need it.
        self._path = None
        self._path_oid = object_id
        # The encoded search result we hand to the client, keyed by the
        # attributes the request asked for. Encoding one costs more than
        # everything else a cached search does, and what comes out only
        # depends on our DN and our attributes, so it is good for as long
        # as we are. Riding along on the entry also means it goes away
        # with us when the object changes, see drop_cached_objects().
        #
        # None without the caches: nothing keeps us then, so we are built
        # anew for every search and would never be asked for a payload we
        # stored. All it would buy is a dict per entry per search.
        # send_entry() takes None for "do not bother".
        if ldap_cache_enabled:
            self.ldap_payloads = {}
        else:
            self.ldap_payloads = None
        # The attributes as the LDIF of our object has them, filled by
        # _load(). See get_entry_attributes().
        self.ldif_values = InsensitiveDict()

        if auth_token:
            self.auth_token = auth_token
        else:
            try:
                self.auth_token
            except Exception:
                self.auth_token = None

        if client:
            self.client = client
        else:
            try:
                self.client
            except Exception:
                self.client = None

        entry.BaseLDAPEntry.__init__(self, dn, *a, **kw)

        # Must be set before _load(): it reads the object through
        # get_object(), which filters by both and keys its caches on
        # them (see get_cache_token_id()).
        self.update_ldif_settings()
        # The attributes the search asked for, None for all of them.
        self.attributes = get_ldif_attributes(attributes)
        self.attributes_id = get_ldif_attributes_id(self.attributes)

        self.path = path
        if dn != '':
            self._load(object_data=object_data, verify_acls=verify_acls)

    @property
    def path(self):
        """ Get the fs path of our object.

        Resolving it from the OID is an index query, and a search that
        returns thousands of objects would run one for each of them. So
        the search hands us the OID and we resolve the path if anyone
        really wants it.
        """
        if self._path is None:
            if self._path_oid is None:
                return None
            config_paths = get_config_paths(object_id=self._path_oid)
            self._path = re.sub('[/]$', '', config_paths['config_dir'])
        return self._path

    @path.setter
    def path(self, path):
        if path is None:
            self._path = None
        else:
            self._path = re.sub('[/]$', '', path)

    def ldap_verify_acls(self, auth_token=None):
        if auth_token is None:
            auth_token = self.auth_token
        return get_ldap_verify_acls(auth_token)

    def update_ldif_settings(self):
        """ Take over the LDIF settings of our auth token.

        Must run again whenever the token changes: the entry a search
        runs on is created without one (ldaptor looks it up before the
        bind is known) and gets its token assigned afterwards, on every
        search (see OTPmeLDAPServer._cbSearchGotBase()). Resolving only
        in __init__ would leave the search entry on the whitelist of our
        site, and a change of the tokens "ldif_whitelist_attributes"
        would never reach the cache keys built from it.

        Runs for every entry a search builds, so the values themselves
        come from get_ldif_settings(), which caches them.
        """
        ldif_settings = get_ldif_settings(self.auth_token_uuid)
        self.whitelist_attributes = ldif_settings['whitelist_attributes']
        self.settings_id = ldif_settings['settings_id']
        self.on_request_attributes = ldif_settings['on_request_attributes']

    def _load(self, object_data=None, verify_acls=None):
        """ Load LDIF of self.dn.

        A search that builds an entry has read the object already, so it
        hands us its data and we do not read it a second time.
        """
        # Handle subschmema requests.
        if self.dn.getText() == SUBSCHEMA_DN:
            # The object classes of a subschema subentry, as RFC 4512
            # wants them and as OpenLDAP hands them out.
            ldif = f"dn: {self.dn.getText()}\n"
            ldif = f"{ldif}objectClass: top\n"
            ldif = f"{ldif}objectClass: subentry\n"
            ldif = f"{ldif}objectClass: subschema\n"
            ldif = f"{ldif}objectClass: extensibleObject\n"
            ldif = f"{ldif}cn: Subschema\n"
            # Object classes, attribute types, syntaxes, matching rules
            # and matching rule uses of the schema files we loaded.
            ldif = f"{ldif}{schema.get_subschema_ldif()}"
            ldif = f"{ldif}\n"

        else:
            #r = []
            #realm = None
            #for i in reversed(self.dn.getText().split(",")):
            #    if not i.startswith("dc="):
            #        break
            #    if realm:
            #        # Get OTPme client from DN.
            #        self.client = i.split("=")[1]
            #        #msg = f"Using client from DN: {self.client}"
            #        #log.msg(msg, logLevel=logging.DEBUG)
            #    r.insert(0, i.replace("dc=", ""))
            #    x = ".".join(r)
            #    if x == config.realm:
            #        realm = x

            # Handle OTPme object requests.
            if object_data is None:
                if not self.otpme_oid:
                    msg = _("Not an OTPme file backend path: {path}")
                    msg = msg.format(path=self.path)
                    raise OTPmeException(msg)

                if verify_acls is None:
                    verify_acls = self.ldap_verify_acls()

                # Get object data from cache.
                object_data = self.get_object(self.otpme_oid,
                                            fake_dc=self.client,
                                            verify_acls=verify_acls,
                                            attributes=self.attributes)
            object_name = object_data['name']
            object_type = object_data['type']
            ldif = object_data['ldif']

            if object_type == "realm":
                dc_parts = object_name.split(".")
                full_dn = f"dc={',dc='.join(dc_parts)}"
                dc_parts.reverse()
                dn = ""
                for p in dc_parts:
                    if dn == "":
                        dn = f"dc={p}"
                    else:
                        dn = f"dc={p},{dn}"
                    if dn == self.dn:
                        dc = p
                        break

                if dn == full_dn:
                    ldif = f"{chr(10).join(ldif)}\n\n"
                else:
                    # A "dc=" level above the realm object, so there is
                    # no object behind it and get_object() had nothing to
                    # add its operational attributes to.
                    ldif = f"dn: {dn}\nobjectClass: dcObject\ndc: {dc}\n"
                    if self.attributes:
                        requested_attributes = {x.lower() for x in self.attributes}
                        if "subschemasubentry" in requested_attributes:
                            ldif = f"{ldif}subschemaSubentry: {SUBSCHEMA_DN}\n"
                    ldif = f"{ldif}\n"
            else:
                ldif = f"{chr(10).join(ldif)}\n\n"

        ldif = ldif.encode("utf-8")
        try:
            parser = StoreParsedLDIF()
            parser.dataReceived(ldif)
        except Exception as e:
            log_msg = _("Failed to load LDIF: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        entries = parser.seen

        if len(entries) == 0:
            raise LDIFTreeEntryContainsNoEntries
        elif len(entries) > 1:
            raise (LDIFTreeEntryContainsMultipleEntries, entries)
        else:
            # Take the attributes from what the parser saw, not from
            # the entry it built: its items() pulls objectClass to the
            # front, sorts the attribute names and sorts the values of
            # every attribute. We hand out the LDIF of the object as it
            # is, so "otpme-user show_ldif" and a search agree.
            try:
                ldif_values = parser.seen_values[0]
            except IndexError:
                # TODO ugliness and all of its friends
                ldif_values = dict(entries[0].items())
            self.ldif_values = InsensitiveDict()
            for k, v in ldif_values.items():
                self._attributes[k] = attributeset.LDAPAttributeSet(k, v)
                self.ldif_values[k] = list(v)

    def bind(self, password):
        if isinstance(password, bytes):
            password = password.decode("utf-8")
        return defer.maybeDeferred(self._bind, password)

    def _bind(self, password):
        """ Authenticate user against OTPme. """
        if self.client is None:
            log_msg = _("Missing client DC: {dn_text}", log=True)[1]
            log_msg = log_msg.format(dn_text=self.dn.getText())
            self.logger.warning(log_msg)
            raise ldaperrors.LDAPInvalidCredentials

        # Get username from DN.
        username = self.dn.getText().split(",")[0].split("=")[1]

        result = backend.search(object_type="client",
                                attribute="name",
                                value=self.client,
                                realm=config.realm,
                                site=config.site,
                                return_type="instance")

        if not result:
            log_msg = _("Unknown client: {client}", log=True)[1]
            log_msg = log_msg.format(client=self.client)
            self.logger.warning(log_msg)
            raise ldaperrors.LDAPInvalidCredentials

        do_auth = True
        cache_auth = False
        auth_client = result[0]
        if auth_client.auth_cache_enabled:
            cache_auth = True
            try:
                auth_cache_timeout = auth_client.auth_cache_timeout
                self.auth_token_uuid = auth_cache.verify(self.client,
                                                        username,
                                                        password,
                                                        auth_cache_timeout)
                self.update_ldif_settings()
                # Get audit logger.
                audit_logger = config.audit_logger
                log_msg = _("User authenticated to ldapd by cache: {username}", log=True)[1]
                log_msg = log_msg.format(username=username)
                self.logger.info(log_msg)
                if audit_logger:
                    audit_msg = f"{config.daemon_name}: {log_msg}"
                    audit_logger.info(audit_msg)
                do_auth = False
            except AuthFailed:
                do_auth = True
            except Exception as e:
                do_auth = True
                log_msg = _("Auth cache failed: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)

        if do_auth:
            # Get authd connection.
            try:
                authd_conn = connections.get("authd",
                                            realm=config.realm,
                                            site=config.site,
                                            auto_auth=False,
                                            do_preauth=False,
                                            auto_preauth=False,
                                            interactive=False,
                                            handle_response=True,
                                            socket_uri=config.authd_socket_path,
                                            local_socket=True,
                                            use_ssl=False,
                                            handle_host_auth=False,
                                            handle_user_auth=False,
                                            encrypt_session=False)
            except Exception as e:
                log_msg = _("Failed to get authd connection: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
                raise

            # Build command args.
            command_args = {
                            'username'  : username,
                            'password'  : password,
                            'client'    : self.client,
                            }

            # Send verify request.
            try:
                status, \
                status_code, \
                auth_response, \
                binary_data = authd_conn.send(command="verify",
                                    command_args=command_args)
            except Exception as e:
                log_msg = _("Failed to authenticate user: {username}: {error}", log=True)[1]
                log_msg = log_msg.format(username=username, error=e)
                self.logger.warning(log_msg)
                raise ldaperrors.LDAPInvalidCredentials from e
            finally:
                authd_conn.close()

            if status is False:
                log_msg = _("Failed to authenticate user: {username}: {response}", log=True)[1]
                log_msg = log_msg.format(username=username, response=auth_response)
                self.logger.warning(log_msg)
                raise ldaperrors.LDAPInvalidCredentials

            # Set auth token.
            self.auth_token_uuid = auth_response[0]['login_token_uuid']
            self.update_ldif_settings()
            # Cache authentication.
            if cache_auth:
                try:
                    session_uuid= auth_response[0]['session']
                except KeyError:
                    session_uuid = None
                auth_cache.add(self.client, username, password, session_uuid, self.auth_token_uuid)

        return self

    @property
    def otpme_oid(self):
        otpme_oid = get_oid_from_path(self.path)
        return otpme_oid

    @property
    def auth_token(self):
        """ Get our token, see get_auth_token_entry(). """
        if not self.auth_token_uuid:
            return
        return get_auth_token_entry(self.auth_token_uuid)['token']

    @property
    def auth_token_active(self):
        """ Whether our token is there, it and its user are enabled, and
        it may still come in through our client, see get_access_entry(). """
        if not self.auth_token_uuid:
            return False
        if not get_auth_token_entry(self.auth_token_uuid)['active']:
            return False
        return get_access_entry(self.auth_token_uuid, self.client)['allowed']

    @auth_token.setter
    def auth_token(self, auth_token):
        if auth_token is None:
            self.auth_token_uuid = None
        else:
            # Nothing for the cache. What we are handed came out of it, and
            # putting it back made it younger with each search: a token in
            # use was never read again. Nor may a search that runs bring
            # back one that was dropped meanwhile.
            self.auth_token_uuid = auth_token.uuid
        # The whitelist comes from the token, see update_ldif_settings().
        self.update_ldif_settings()

    def parent(self):
        if self.dn == '':
            # root
            return None
        parentPath, _ = os.path.split(self.path)
        return self.__class__(parentPath, self.dn.up())

    #def _sync_children(self):
    #    child_objects = {}
    #    children = []
    #    get_childs = True

    #    if self.dn != "":
    #        if self.o.type == "realm":
    #            dc_parts = self.o.name.split(".")
    #            full_dn = "dc=" + ",dc=".join(dc_parts)
    #            if self.dn != full_dn:
    #                dc_parts.reverse()
    #                object_dn = ""
    #                match = False
    #                for p in dc_parts:
    #                    if object_dn == "":
    #                        object_dn = "dc=" + p
    #                    else:
    #                        object_dn = "dc=" + p + "," + object_dn
    #                    if match:
    #                        break
    #                    if object_dn == self.dn:
    #                        match = True

    #                get_childs = False
    #                object_base = object_dn.split(",")[0]
    #                child_objects[object_dn] = [self.path, object_base]


    #    if get_childs:
    #        try:
    #            filenames = os.listdir(self.path)
    #        except OSError, e:
    #            if e.errno == e.errno.ENOENT:
    #                pass
    #            else:
    #                raise

    #        for fn in filenames:
    #            ext = fn.split(".")[-1:][0]

    #            if ext not in config.object_types:
    #                continue

    #            object_path = os.path.join(self.path, fn)
    #            object_id = get_oid_from_path(object_path)
    #            object_dn = False

    #            result = backend.search(attributes="read_oid",
    #                                    value=object_id.read_oid,
    #                                    return_attributes=['ldif:dn'])
    #            if result:
    #                object_dn = result[0]
    #            else:
    #                o = backend.get_object(object_id=object_id)
    #                if o:
    #                    if o.type == "realm":
    #                        object_dn = "dc=" + o.name.split(".")[-1]
    #                    else:
    #                        for a in o.ldif:
    #                            if a.startswith('dn: '):
    #                                object_dn = re.sub('^dn: ', '', a)
    #                                break
    #        if object_dn:
    #            object_base = object_dn.split(",")[0]
    #            child_objects[object_dn] = [object_path, object_base]

    #    for object_dn in child_objects:
    #        object_path = child_objects[object_dn][0]
    #        object_base = child_objects[object_dn][1]

    #        dn = distinguishedname.DistinguishedName(
    #            listOfRDNs=((distinguishedname.RelativeDistinguishedName(object_base),)
    #                        + self.dn.split()))
    #        e = self.__class__(os.path.join(object_path), dn)
    #        children.append(e)
    #    return children

    #def _children(self, callback=None):
    #    children = self._sync_children()
    #    if callback is None:
    #        return children
    #    else:
    #        for c in children:
    #            callback(c)
    #        return None

    #def children(self, callback=None):
    #    return defer.maybeDeferred(self._children, callback=callback)

    def lookup(self, dn):
        """
        Lookup the given object (dn) and return it as
        distinguishedname.DistinguishedName.
        """
        # Runs for the base of every request, so this is where a bind
        # gets its caches up to date.
        sync_outdated_objects()
        object_dn = dn.getText()

        cache_entry = None
        if object_dn != SUBSCHEMA_DN:
            # The client belongs to the request, not to the object, so
            # take it from the DN we were asked for -- every time, and
            # also when there is none. Reading it back out of the cache
            # would hand one client the client of another, and leaving
            # it alone would carry the one of the request before along.
            client, real_dn, realm = split_client_dn(object_dn)
            self.client = client
            cache_entry = get_lookup_cache(real_dn)

        if object_dn == SUBSCHEMA_DN:
            config_dir = self.path
        elif cache_entry is not None:
            config_dir = cache_entry['config_dir']
        else:
            # Get object UUID from backend via 'dn' search.
            result = backend.search(attribute="ldif:dn",
                                    value=real_dn,
                                    realm=realm)
                                    # No need to add site because DN includes site (dc=...).
                                    #site=site)
            if len(result) == 0:
                return defer.fail(ldaperrors.LDAPNoSuchObject(dn))

            uuid = result[0]
            # Get object config dir.
            object_id = backend.get_oid(uuid, instance=True)
            config_dir = get_config_paths(object_id=object_id)['config_dir']
            update_lookup_cache(real_dn, config_dir, object_id)

        if not os.path.isdir(config_dir):
            return defer.fail(ldaperrors.LDAPNoSuchObject(dn))

        dn = distinguishedname.DistinguishedName(object_dn)

        # Create object instance and return it.
        e = self.__class__(config_dir, dn, self.auth_token, self.client)
        return defer.succeed(e)

    def __repr__(self):
        return f'{self.__class__.__name__}({self.path!r}, {self.dn.getText()!r})'

    def gen_cache_key(self, filterObject, sizeLimit=0, timeLimit=0, scope=None):
        """ Generate cache key for ldap search cache.

        The scope belongs in it: the same filter under the same base
        returns something else with "base" than it does with "sub", and
        a shared cache would carry that mix over to every process.
        """
        # Imported here and not at the top of the module: this
        # import is what installs twisteds reactor (ldapsyntax
        # reaches ldapclient, which does "from twisted.internet
        # import reactor"). At module level that happens before
        # ldapd forks its workers, and they would all share the
        # one they inherit -- above all its wakeup pipe, the one
        # callFromThread() writes a byte into to get the reactor
        # moving. Down here the first import happens in a worker
        # that has a reactor of its own by then.
        from ldaptor.protocols.ldap import ldapsyntax
        value =  None
        cache_key = self.dn.getText()

        if isinstance(filterObject, pureldap.LDAPFilter_and):
            cache_key += "+and"
            for f in filterObject:
                cache_key += self.gen_cache_key(f)

        elif isinstance(filterObject, pureldap.LDAPFilter_or):
            cache_key += "+or"
            for f in filterObject:
                cache_key += self.gen_cache_key(f)
        else:
            if isinstance(filterObject, pureldap.LDAPFilter_present):
                cache_key += "+present="
                cache_key += filterObject.value.decode()
            elif isinstance(filterObject, pureldap.LDAPFilter_equalityMatch):
                cache_key += "+equalityMatch="
                cache_key += filterObject.attributeDesc.value.decode()
                cache_key += filterObject.assertionValue.value.decode()
            elif isinstance(filterObject, pureldap.LDAPFilter_substrings):
                cache_key += "+substrings="
                cache_key += filterObject.type.decode()
                sub_count = 0
                for s in filterObject.substrings:
                    s_value = s.value
                    if isinstance(s_value, bytes):
                        s_value = s_value.decode("utf-8")
                        cache_key += s_value
                    if isinstance(filterObject.substrings[sub_count],
                                pureldap.LDAPFilter_substrings_initial):
                        if not value:
                            value = f"{s_value}*"
                        else:
                            value = f"{value}{value}{s_value}*"
                        cache_key += value
                    elif isinstance(filterObject.substrings[sub_count],
                                    pureldap.LDAPFilter_substrings_any):
                        if not value:
                            value = f"*{s_value}*"
                        else:
                            if value.endswith("*"):
                                value = f"{value}{s_value}*"
                            else:
                                value = f"{value}*{s_value}*"
                        cache_key += value
                    elif isinstance(filterObject.substrings[sub_count],
                                    pureldap.LDAPFilter_substrings_final):
                        if not value:
                            value = f"*{s_value}"
                        else:
                            if value.endswith("*"):
                                value = f"{value}{s_value}"
                            else:
                                value = f"{value}*{s_value}"
                        cache_key += value
                    sub_count += 1

            # The value as it is: it is not always a number (a time,
            # see get_ordering_bound()), and one that is wrong fails
            # in the search, with its message.
            elif isinstance(filterObject, pureldap.LDAPFilter_greaterOrEqual):
                cache_key += "+greaterOrEqual="
                cache_key += filterObject.attributeDesc.value.decode()
                cache_key += "="
                cache_key += filterObject.assertionValue.value.decode()
            elif isinstance(filterObject, pureldap.LDAPFilter_lessOrEqual):
                cache_key += "+lessOrEqual="
                cache_key += filterObject.attributeDesc.value.decode()
                cache_key += "="
                cache_key += filterObject.assertionValue.value.decode()
            elif isinstance(filterObject, pureldap.LDAPFilter_not):
                if isinstance(filterObject.value, pureldap.LDAPFilter_present):
                    msg = _("Invalid search filter: not filter with '*'")
                    raise ldapsyntax.MatchNotImplemented(msg)
                if isinstance(filterObject.value, pureldap.LDAPFilter_substrings):
                    cache_key += self.gen_cache_key(filterObject.value)
                elif isinstance(filterObject.value, pureldap.LDAPFilter_equalityMatch):
                    cache_key += "+not="
                    cache_key += f'!{filterObject.value.assertionValue.value.decode()}'
                else:
                    msg = _("Invalid search filter: unsupported inner filter type in NOT: {t}")
                    msg = msg.format(t=type(filterObject.value).__name__)
                    raise ldapsyntax.MatchNotImplemented(msg)

        cache_key += f"{sizeLimit}"
        cache_key += f"{timeLimit}"
        if scope is not None:
            cache_key += f"+scope={scope}"

        return cache_key

    def get_ldif_attribute(self, attribute):
        from ldaptor.protocols.ldap import ldapsyntax
        x = attribute.lower()
        try:
            try:
                ldif_attribute = config.ldap_object_class_mappings[x]
            except Exception:
                ldif_attribute = config.ldap_attribute_type_mappings[x]
        except Exception as e:
            msg = _("Invalid attribute: {attribute}")
            msg = msg.format(attribute=attribute)
            raise ldapsyntax.MatchNotImplemented(msg) from e
        ldif_attribute = f"ldif:{ldif_attribute}"
        return ldif_attribute

    def get_filter_attributes(self, filterObject):
        """ The LDIF attributes a filter tests, by their names in the
        LDIF (as view:attribute:<attr> names them). """
        if filterObject is None:
            return []
        if isinstance(filterObject, (pureldap.LDAPFilter_and,
                                    pureldap.LDAPFilter_or)):
            attributes = []
            for f in filterObject:
                for x in self.get_filter_attributes(f):
                    if x in attributes:
                        continue
                    attributes.append(x)
            return attributes
        attribute = self.decode_ldap_filter(filterObject)[0]
        if attribute is None:
            return []
        ldif_attribute = self.get_ldif_attribute(attribute)
        return [ldif_attribute.split(":", 1)[1]]

    def remove_hidden(self, filterObject, whitelist_only):
        """ The filter without what it tests of attributes that are shown
        on no object, None if it cannot match anything then.

        Such a test is neither true nor false but undefined, see
        RFC 4511 (4.5.1.7). Else (mobile=0170*) would find by a number
        that is not handed out, digit by digit. In an "or"
        the others decide, an "and" with one never matches, and the "not"
        of one is undefined as well. Once per search, so it costs nothing
        per object. """
        if filterObject is None:
            return filterObject
        if isinstance(filterObject, pureldap.LDAPFilter_and):
            parts = []
            for x_filter in filterObject:
                x_part = self.remove_hidden(x_filter, whitelist_only)
                if x_part is None:
                    return None
                parts.append(x_part)
            return pureldap.LDAPFilter_and(parts)
        if isinstance(filterObject, pureldap.LDAPFilter_or):
            parts = []
            for x_filter in filterObject:
                x_part = self.remove_hidden(x_filter, whitelist_only)
                if x_part is not None:
                    parts.append(x_part)
            if not parts:
                return None
            if len(parts) == 1:
                return parts[0]
            return pureldap.LDAPFilter_or(parts)
        for x_attr in self.get_filter_attributes(filterObject):
            if is_hidden_ldif_attribute(x_attr, self.whitelist_attributes,
                                        whitelist_only):
                return None
        return filterObject

    def filter_may_see(self, object_id, attributes, attribute_verifier):
        """ Whether we may see every attribute in <attributes> on the
        object, and so whether the filter may have matched on it.

        The filter is matched against the whole LDIF in the index, the
        view:attribute ACL only takes attributes out of what we send
        back. Without this, (mobile=0170*) found the users whose number
        starts so, also for one who may not see mobile: a number could
        be guessed digit by digit.
        """
        object_acls = None
        try:
            object_acls = global_ldif_cache[object_id.read_oid]['data']['acls']
        except (KeyError, TypeError):
            pass
        if object_acls is None:
            object_acls = get_object_acls(object_id)
        visible = attribute_verifier.get_visible(attributes, object_acls,
                                                object_id.object_type)
        return len(visible) == len(attributes)

    def decode_and_filter(self, filterObject, search_attributes=None):
        if search_attributes is None:
            search_attributes = {}
        for f in filterObject:
            if isinstance(f, pureldap.LDAPFilter_and):
                search_attributes = self.decode_and_filter(f, search_attributes)
                continue
            if isinstance(f, pureldap.LDAPFilter_or):
                search_attributes = self.decode_or_filter(f, search_attributes)
                continue
            attribute, \
            value, \
            greater_than, \
            less_than = self.decode_ldap_filter(f)
            ldif_attribute = self.get_ldif_attribute(attribute)
            try:
                attr_data = search_attributes[ldif_attribute]
            except KeyError:
                attr_data = {}
                search_attributes[ldif_attribute] = attr_data
            try:
                and_values = attr_data['values']
            except KeyError:
                and_values = []
                attr_data['values'] = and_values
            if less_than is not None or greater_than is not None:
                if less_than is not None:
                    and_values.append({'less_than':less_than})
                if greater_than is not None:
                    and_values.append({'greater_than':greater_than})
            else:
                and_values.append(value)
        return search_attributes

    def decode_or_filter(self, filterObject, search_attributes=None):
        if search_attributes is None:
            search_attributes = {}
        for f in filterObject:
            if isinstance(f, pureldap.LDAPFilter_or):
                search_attributes = self.decode_or_filter(f, search_attributes)
                continue
            if isinstance(f, pureldap.LDAPFilter_and):
                search_attributes = self.decode_and_filter(f, search_attributes)
                continue
            attribute, \
            value, \
            greater_than, \
            less_than = self.decode_ldap_filter(f)
            ldif_attribute = self.get_ldif_attribute(attribute)
            # Set attribute.
            try:
                attr_data = search_attributes[ldif_attribute]
            except Exception:
                attr_data = {}
                search_attributes[ldif_attribute] = attr_data
            try:
                or_values = attr_data['or_values']
            except KeyError:
                or_values = []
                attr_data['or_values'] = or_values
            if less_than is not None or greater_than is not None:
                if less_than is not None:
                    or_values.append({'less_than':less_than})
                if greater_than is not None:
                    or_values.append({'greater_than':greater_than})
            else:
                or_values.append(value)
        return search_attributes

    def get_ordering_bound(self, attribute, value, greater):
        """ The bound of a >= (<greater>) or <= filter, without the value
        itself: the index compares with > and <.

        A number for a number. For a GeneralizedTime attribute (e.g.
        createTimestamp) a GeneralizedTime in UTC to whole seconds, as
        the index holds it, one second before or after the value: it
        compares as text there, see get_bound_column(). """
        import math
        from ldaptor.protocols.ldap import ldapsyntax
        from otpme.lib.extensions.base.base import generalized_time
        if isinstance(value, bytes):
            value = value.decode()
        if schema.is_generalized_time(attribute):
            try:
                timestamp = schema.parse_generalized_time(value)
            except ValueError as e:
                msg = _("Invalid time in search filter: {attribute}: {value}")
                msg = msg.format(attribute=attribute, value=value)
                raise ldapsyntax.MatchNotImplemented(msg) from e
            if greater:
                return generalized_time(math.ceil(timestamp) - 1)
            return generalized_time(math.floor(timestamp) + 1)
        try:
            number = int(value)
        except ValueError as e:
            msg = _("Search filter needs a number: {attribute}: {value}")
            msg = msg.format(attribute=attribute, value=value)
            raise ldapsyntax.MatchNotImplemented(msg) from e
        if greater:
            return number - 1
        return number + 1

    def decode_ldap_filter(self, filterObject):
        """ Decode ldap filter object. """
        from ldaptor.protocols.ldap import ldapsyntax
        value = None
        less_than = None
        attribute = None
        greater_than = None
        if isinstance(filterObject, pureldap.LDAPFilter_present):
            attribute = filterObject.value.decode()
            value = "*"
        elif isinstance(filterObject, pureldap.LDAPFilter_equalityMatch):
            attribute = filterObject.attributeDesc.value.decode()
            value = filterObject.assertionValue.value.decode()
            value = stuff.string_to_type(value)
        elif isinstance(filterObject, pureldap.LDAPFilter_substrings):
            value = None
            sub_count = 0
            attribute = filterObject.type.decode()
            for f in filterObject.substrings:
                s_value = f.value
                if isinstance(s_value, bytes):
                    s_value = s_value.decode("utf-8")
                if isinstance(filterObject.substrings[sub_count],
                            pureldap.LDAPFilter_substrings_initial):
                    if not value:
                        value = f"{s_value}*"
                    else:
                        value = f"{value}{value}{s_value}*"
                elif isinstance(filterObject.substrings[sub_count],
                                pureldap.LDAPFilter_substrings_any):
                    if not value:
                        value = f"*{s_value}*"
                    else:
                        if value.endswith("*"):
                            value = f"{value}{s_value}*"
                        else:
                            value = f"{value}*{s_value}*"
                elif isinstance(filterObject.substrings[sub_count],
                                pureldap.LDAPFilter_substrings_final):
                    if not value:
                        value = f"*{s_value}"
                    else:
                        if value.endswith("*"):
                            value = f"{value}{s_value}"
                        else:
                            value = f"{value}*{s_value}"
                sub_count += 1
        elif isinstance(filterObject, pureldap.LDAPFilter_greaterOrEqual):
            attribute = filterObject.attributeDesc.value.decode()
            greater_than = self.get_ordering_bound(attribute,
                                        filterObject.assertionValue.value,
                                        greater=True)
        elif isinstance(filterObject, pureldap.LDAPFilter_lessOrEqual):
            attribute = filterObject.attributeDesc.value.decode()
            less_than = self.get_ordering_bound(attribute,
                                        filterObject.assertionValue.value,
                                        greater=False)
        elif isinstance(filterObject, pureldap.LDAPFilter_not):
            if isinstance(filterObject.value, pureldap.LDAPFilter_present):
                msg = _("Invalid search filter: not filter with '*'")
                raise ldapsyntax.MatchNotImplemented(msg)
            if isinstance(filterObject.value, pureldap.LDAPFilter_substrings):
                attribute, \
                value, \
                greater_than, \
                less_than = self.decode_ldap_filter(filterObject.value)
                value = f"!{value}"
            elif isinstance(filterObject.value, pureldap.LDAPFilter_equalityMatch):
                attribute = filterObject.value.attributeDesc.value.decode()
                value = f'!{filterObject.value.assertionValue.value.decode()}'
            else:
                msg = _("Invalid search filter: unsupported inner filter type in NOT: {t}")
                msg = msg.format(t=type(filterObject.value).__name__)
                raise ldapsyntax.MatchNotImplemented(msg)
        else:
            msg = "Invalid ldap filter: {filterObject}"
            msg = msg.format(filterObject=type(filterObject))
            raise OTPmeException(msg)
        return attribute, value, greater_than, less_than

    def search_otpme(self, filterText=None, filterObject=None,
        attributes=(), sizeLimit=0, timeLimit=0, typesOnly=0, **kwargs):
        """ Search OTPme backend. """
        #if filterObject is None and filterText is None:
        #    filterObject = pureldap.LDAPFilterMatchAll

        ## Whats ldapfilter?????
        ##elif filterObject is None and filterText is not None:
        ##    filterObject = ldapfilter.parseFilter(filterText)

        ##elif filterObject is not None and filterText is not None:
        ##    f = ldapfilter.parseFilter(filterText)
        ##    filterObject=pureldap.LDAPFilter_and((f, filterObject))

        #elif filterObject is not None and filterText is None:
        #    pass

        if isinstance(filterObject, pureldap.LDAPFilter_and):
            search_attributes = {}
            search_attributes = self.decode_and_filter(filterObject, search_attributes)
            result_uuids = self._search_otpme(attributes=search_attributes,
                                            size_limit=sizeLimit,
                                            **kwargs)
        elif isinstance(filterObject, pureldap.LDAPFilter_or):
            search_attributes = {}
            search_attributes = self.decode_or_filter(filterObject, search_attributes)
            result_uuids = self._search_otpme(attributes=search_attributes,
                                            size_limit=sizeLimit,
                                            **kwargs)
        else:
            attribute, \
            value, \
            greater_than, \
            less_than = self.decode_ldap_filter(filterObject)
            ldif_attribute = self.get_ldif_attribute(attribute)
            result_uuids = self._search_otpme(attribute=ldif_attribute,
                                            value=value,
                                            less_than=less_than,
                                            greater_than=greater_than,
                                            size_limit=sizeLimit,
                                            **kwargs)
        if sizeLimit > 0:
            result_uuids = result_uuids[:sizeLimit]

        return result_uuids

    def get_object(self, object_id, verify_acls=None, fake_dc=None,
        attributes=None, auth_token=None, attribute_verifier=None,
        whitelist_only=None):
        global user_ldif_cache
        global global_ldif_cache
        attributes_id = get_ldif_attributes_id(attributes)
        read_oid = object_id.read_oid
        object_type = object_id.object_type

        # Loading our token means a backend query, so a search that runs
        # us for each of its objects resolves it once and hands it over.
        if auth_token is None:
            auth_token = self.auth_token

        if verify_acls is None:
            verify_acls = True
            if auth_token:
                if auth_token.is_admin():
                    verify_acls = False

        if verify_acls and not auth_token:
            msg = _("Unable to verify ACLs without token.")
            raise OTPmeException(msg)

        # Try to get the object data from the LDIF cache. Also without a
        # token: the search base of every request is built before the
        # bind is known, so it comes without one and would otherwise be
        # rendered again for every single request.
        cache_token_id = get_cache_token_id(auth_token, self.settings_id,
                                        attributes_id, verify_acls)
        try:
            object_data = user_ldif_cache[cache_token_id][read_oid]['data']
            object_data = copy_ldif_data(object_data)
        except Exception:
            object_data = None
        if object_data:
            # The DN we rendered carries the fake dc of the client it
            # was rendered for, so an entry of another one is of no use
            # to us.
            use_cache_entry = True
            object_client = object_data['client']
            if object_client:
                if object_client != self.client:
                    use_cache_entry = False
            if use_cache_entry:
                user_ldif_cache[cache_token_id][read_oid]['time'] = time.time()
                #count_cache("ldif", True)
                return object_data
        #count_cache("ldif", False)

        # Try to get object data from global cache.
        do_search = True
        try:
            cache_entry = global_ldif_cache[read_oid]
        except KeyError:
            cache_entry = None
        if cache_entry is not None:
            object_data = copy_ldif_data(cache_entry['data'])
            do_search = False
            # This cache is shared by every token, and a search that
            # verifies no ACLs does not fetch any. Taking its entry for
            # one that does would filter every attribute away, so get
            # them -- and only them. Searching for the object again
            # would put the ACL filter in front of it, and an object
            # that filter does not let through would come back as
            # unknown even though we are holding it right here.
            if verify_acls and object_data['acls'] is None:
                object_acls = get_object_acls(object_id)
                object_data['acls'] = object_acls
                cache_entry['data']['acls'] = object_acls
        # Whether the raw LDIF of the object was there. A miss here means
        # we have to ask the backend for it.
        #count_cache("raw", not do_search)

        if do_search:
            # Try to get object data from backend.
            result = self._search_otpme(object_type=object_type,
                                        attribute="read_oid",
                                        value=read_oid)
            if len(result) > 1:
                msg = _("Found more than one object for: {oid}")
                msg = msg.format(oid=read_oid)
                raise OTPmeException(msg)

            try:
                object_data = copy_ldif_data(global_ldif_cache[read_oid]['data'])
            except Exception:
                object_data = None

            if object_data is None:
                # Filling global_ldif_cache is a side effect of the
                # search above, and the search caches its own result --
                # so one that answers from that cache fills in nothing.
                # Both caches are dropped when an object changes, but
                # not by the same signal: the search cache goes on a
                # clear trigger, this one per OID through
                # sync_outdated_objects(). Where the OID is dropped
                # after the search cache was refilled we end up here
                # with the object sitting in the backend, in no cache,
                # and a search that does not go looking for it. So ask
                # once more, this time without its cache.
                self._search_otpme(object_type=object_type,
                                    attribute="read_oid",
                                    value=read_oid,
                                    _no_func_cache=True)
                try:
                    object_data = copy_ldif_data(global_ldif_cache[read_oid]['data'])
                except Exception:
                    object_data = None

            if object_data is None:
                msg = _("Unknown object: {oid}")
                msg = msg.format(oid=read_oid)
                raise UnknownObject(msg)

        object_ldif = object_data['ldif']
        if not object_ldif:
            msg = _("Object without ldif: {oid}")
            msg = msg.format(oid=read_oid)
            raise UnknownObject(msg)

        object_uuid = object_data['uuid']
        object_name = object_data['name']
        object_type = object_data['type']
        object_acls = object_data['acls']
        object_checksum = object_data['checksum']
        # LDAP attribute names are case insensitive. Resolved before the
        # filtering below because the operational attributes after it
        # need it too.
        requested_attributes = None
        if attributes is not None:
            requested_attributes = {x.lower() for x in attributes}
        # A "*" in the list means the client wants every attribute the
        # object has, which is the same thing as naming none at all. It
        # can still be paired with operational attributes, and those are
        # added further down.
        if requested_attributes is None or "*" in requested_attributes:
            # Wildcard search: hold back the attributes that are only
            # handed out when asked for by name.
            for x_attr in dict(object_ldif):
                if x_attr.lower() not in self.on_request_attributes:
                    continue
                object_ldif.pop(x_attr)
        else:
            # Drop what the search did not ask for before we verify any
            # ACL for it.
            for x_attr in dict(object_ldif):
                if x_attr.lower() in requested_attributes:
                    continue
                object_ldif.pop(x_attr)
        # The photo is not in the LDIF of a user: it is an object of its
        # own, read here. For a search that names it, and for one that
        # asks for all attributes unless ldap_on_request_attributes holds
        # it back -- the same rule as for any attribute above. Before the
        # ACL check, which decides about it like about any attribute.
        if object_type == "user":
            want_photo = False
            if requested_attributes is not None \
            and "jpegphoto" in requested_attributes:
                want_photo = True
            elif requested_attributes is None \
            or "*" in requested_attributes:
                if "jpegphoto" not in self.on_request_attributes:
                    want_photo = True
            if want_photo:
                photo = read_photo(object_uuid)
                if photo:
                    object_ldif['jpegPhoto'] = [photo]
        # What is shown on no object: secrets to nobody, admins included,
        # and what is not in the whitelist to a token that has nothing
        # else. A search found out once which of them it is.
        if whitelist_only is None:
            whitelist_only = is_ldif_whitelist_only(verify_acls, auth_token)
        if not verify_acls:
            attribute_verifier = None
        elif attribute_verifier is None:
            # A search has one for all of its objects.
            attribute_verifier = otpme_acl.AttributeVerifier(auth_token)
        visible = get_visible_ldif_attributes(list(object_ldif), object_type,
                                        object_acls,
                                        self.whitelist_attributes,
                                        whitelist_only,
                                        attribute_verifier=attribute_verifier)
        for x_attr in list(object_ldif):
            if x_attr not in visible:
                object_ldif.pop(x_attr)

        # Operational attributes we answer ourselves. They say something
        # about the server, not about the object, so they are in no LDIF
        # and no ACL covers them -- which is why they go in after the ACL
        # filter instead of through it. RFC 4512 has them handed out only
        # to a client that asks for them by name, so a wildcard search
        # never gets here.
        if requested_attributes is not None:
            if "subschemasubentry" in requested_attributes:
                object_ldif['subschemaSubentry'] = [SUBSCHEMA_DN]

        # We filtered above, so let get_ldif() render what is left: its
        # own filter is case sensitive and would drop attributes whose
        # spelling differs from the search request.
        object_ldif = get_ldif(object_ldif, text=False, fake_dc=fake_dc)
        object_data['ldif'] = object_ldif

        # Caching this does not depend on whether we verified any ACLs.
        # The key covers the token, the LDIF whitelist, the attributes
        # the search asked for and the ACL check itself (see
        # get_cache_token_id()), so what we put in matches what we would
        # build again. Tying it to the ACL check left a token with
        # "ldap_verify_acls" turned off -- the fast path -- without any
        # cache at all.
        if cache_token_id not in user_ldif_cache:
            user_ldif_cache[cache_token_id] = {}
        user_ldif_cache[cache_token_id][read_oid] = {}
        user_ldif_cache[cache_token_id][read_oid]['time'] = time.time()
        user_ldif_cache[cache_token_id][read_oid]['data'] = {
                                            'uuid'      : object_uuid,
                                            'read_oid'  : read_oid,
                                            'name'      : object_name,
                                            'type'      : object_type,
                                            'ldif'      : object_ldif,
                                            'acls'      : object_acls,
                                            'checksum'  : object_checksum,
                                            'client'    : self.client,
                                            }
        return object_data

    @ldap_search_cache.cache_method()
    def _search_otpme(self, attribute=None, value=None, attributes=None,
        object_type=None, less_than=None, greater_than=None,
        size_limit=0, scope="one", verify_acls=True, **kwargs):
        """ Search OTPme objects.

        The kwargs are for <_no_func_cache>, which the cache decorator
        reads but hands down to us as well.
        """
        global global_ldif_cache
        global uuid_to_oid
        search_attributes = {
                                #'l'     : {'value':"Sitename",},
                                'template'  : {'value':False,},
                            }
        if verify_acls:
            search_attributes['acl'] = {
                                        'values' : [
                                                    "*:edit",
                                                    "*:edit:*",
                                                    "*:view",
                                                    "*:view:*",
                                                    "*:view_all",
                                                    "*:view_all:*",
                                                    "*:view_public",
                                                    "*:view_public:*",
                                                    "*:view:attribute",
                                                    "*:view:attribute:*",
                                                    "*:view_all:attribute",
                                                    "*:view_all:attribute:*",
                                                    "*:view_public:attribute",
                                                    "*:view_public:attribute:*",
                                                    ],
                                    }
            # And the ACL groups that grant one of them on an object we
            # serve (e.g. realm_user, which every realm user gets on
            # the users, groups and units of a site).
            ldap_types = [x for x in config.tree_object_types
                        if config.get_ldap_settings(x)]
            for x_uuid in otpme_acl.get_view_aclgroups(ldap_types):
                search_attributes['acl']['values'].append(f"*:@{x_uuid}")

        # Add attribute and values.
        if attribute and value is not None:
            search_attributes[attribute] = {'value':value}
        if attribute and less_than is not None:
            search_attributes[attribute] = {'less_than':less_than}
        if attribute and greater_than is not None:
            search_attributes[attribute] = {'greater_than':greater_than}

        # Add attributes and values.
        if attributes:
            for attr in attributes:
                vals = attributes[attr]
                search_attributes[attr] = vals

        # The scope narrows a search down to what lies under us, and for
        # that both branches below reach for self.otpme_oid. Asked for
        # one object by its read_oid there is nothing to narrow: the OID
        # names it already, and it is usually not one of ours -- a search
        # under a realm gets its users through here. Doing it anyway
        # replaced the object type we were given with our own and put our
        # name in front of it as a filter, so the object came back as
        # unknown. See get_object().
        if attribute != "read_oid":
            ldap_settings = config.get_ldap_settings(self.otpme_oid.object_type)
            if ldap_settings:
                object_scopes = ldap_settings['scopes']
                default_scope = ldap_settings['default_scope']
                if scope not in object_scopes:
                    scope = default_scope
            if scope == "one":
                object_type = self.otpme_oid.object_type
                search_attributes['name'] = {'value':self.otpme_oid.name}
            if scope == "sub":
                path = f"{self.otpme_oid.path}/*"
                search_attributes['path'] = {'value':path}

        return_attributes = ['read_oid', 'name', 'object_type', 'ldif', 'checksum']

        # Without an object type the backend queries every one of them,
        # and OTPme has 31 while only the ones registered as LDAP objects
        # can ever carry an LDIF. The rest cannot match, but each of them
        # still costs a query the database has to plan.
        object_types = None
        if object_type is None:
            object_types = list(config.ldap_object_types)

        # LDAP attribute values are matched without regard to case, an
        # OID is not: it names exactly one object, and matching it
        # loosely finds nothing at all for a name that has an upper case
        # letter in it -- see the note in index_search().
        case_sensitive = attribute == "read_oid"

        result = backend.search(object_type=object_type,
                                object_types=object_types,
                                attributes=search_attributes,
                                case_sensitive=case_sensitive,
                                return_raw_acls=verify_acls,
                                less_than=less_than,
                                greater_than=greater_than,
                                return_attributes=return_attributes,
                                max_results=size_limit)

        # Asked for the ACLs we get them next to the objects, otherwise
        # the objects are all there is.
        if verify_acls:
            acls = result['acls']
            objects = result['objects']
        else:
            acls = None
            objects = result

        for x_uuid in objects:
            object_name = objects[x_uuid]['name']
            object_id = objects[x_uuid]['read_oid']
            object_type = objects[x_uuid]['object_type']
            object_checksum = objects[x_uuid]['checksum']
            object_ldif = objects[x_uuid]['ldif']
            # None, not an empty list: we did not ask for them, and
            # whoever finds this in the cache has to tell "this object
            # has no ACLs" from "nobody looked".
            object_acls = None
            if verify_acls:
                object_acls = acls[x_uuid]

            uuid_to_oid[x_uuid] = object_id

            try:
                cache_entry = global_ldif_cache[object_id]
            except KeyError:
                cache_entry = None

            if cache_entry is not None:
                if cache_entry['data']['checksum'] == object_checksum:
                    # Data is unchanged. But we just got the checksum from
                    # the backend, so mark the entry as verified: it saves
                    # get_object() one index query per object.
                    cache_entry['time'] = time.time()
                    continue

            global_ldif_cache[object_id] = {}
            global_ldif_cache[object_id]['time'] = time.time()
            global_ldif_cache[object_id]['data'] = {
                                                'uuid'      : x_uuid,
                                                'read_oid'  : object_id,
                                                'name'      : object_name,
                                                'type'      : object_type,
                                                'ldif'      : object_ldif,
                                                'acls'      : object_acls,
                                                'checksum'  : object_checksum,
                                                }

        return list(objects.keys())

    def search(self, filterText=None, filterObject=None, attributes=(),
        scope=None, derefAliases=None, sizeLimit=0,
        timeLimit=0, typesOnly=0, callback=None):
        """ Start search as thread. """
        from twisted.internet import threads
        # Run search as thread.
        # http://www.ianbicking.org/twisted-and-threads.html
        search_defer = threads.deferToThread(self._search,
                                    filterText=filterText,
                                    filterObject=filterObject,
                                    attributes=attributes,
                                    scope=scope,
                                    derefAliases=derefAliases,
                                    sizeLimit=sizeLimit,
                                    timeLimit=timeLimit,
                                    typesOnly=typesOnly)
        if callback is None:
            return search_defer

        def send_entries(entries):
            """ Hand the entries to our caller.

            It writes them to the client, and a twisted transport must
            only be written to from the reactor thread. So this must not
            happen in our search thread: it corrupts the TLS state of the
            connection (bio_read() of a connection that is gone).
            """
            for x_entry in entries:
                callback(x_entry)
            # Let go of them here. The thread that ran the search keeps
            # its result until it is handed its next job, and that
            # result is this list -- a whole search worth of entries
            # parked in a worker that may not see another search for
            # hours. Returning an empty list is not enough, the thread
            # holds the list itself, so it has to be emptied.
            entries.clear()
            return []

        search_defer.addCallback(send_entries)
        return search_defer

    def _search(self, filterText=None, filterObject=None, attributes=(),
        scope=None, derefAliases=None, sizeLimit=0,
        timeLimit=0, typesOnly=0):
        """ Search LDAP object.

        Returns the entries we found. Sending them to the client is the
        job of our caller, see search().
        """
        from ldaptor.protocols import pureldap
        global ldap_cache
        global user_ldif_cache
        global ldap_query_cache
        global global_ldif_cache
        results = []
        schema_search = False

        # Get rid of what changed since our last search before we answer
        # anything from cache.
        sync_outdated_objects()
        # Our settings were resolved when we got our token, before that.
        # They are part of the cache keys: with the old ones the first
        # search after a change was answered from the old entries.
        self.update_ldif_settings()

        if scope is None:
            scope = pureldap.LDAP_SCOPE_wholeSubtree
        if derefAliases is None:
            derefAliases = pureldap.LDAP_DEREF_neverDerefAliases

        if scope == pureldap.LDAP_SCOPE_wholeSubtree:
            scope = "sub"
        elif scope == pureldap.LDAP_SCOPE_singleLevel:
            scope = "one"
        elif scope == pureldap.LDAP_SCOPE_baseObject:
            scope = "base"
        else:
            msg = _("Unknown search scope: {scope!r}")
            msg = msg.format(scope=scope)
            raise ldaperrors.LDAPProtocolError(msg)

        # Handle schema search requests.
        #
        # A client that knows where our schema lives asks for it by DN,
        # with whatever filter it likes ("(objectClass=*)" is what
        # ldapsearch sends when it is given none). The subschema is the
        # only thing that DN holds, so the filter has nothing to select
        # and we answer it either way. Deciding by filter alone would
        # send those searches into the object search below, where our
        # path is the tree root and no OID resolves.
        if self.dn.getText() == SUBSCHEMA_DN:
            schema_search = True
        elif isinstance(filterObject, pureldap.LDAPFilter_equalityMatch):
            # A client that does not know the DN searches its own base
            # for the subschema instead, so that filter picks it too.
            attribute = filterObject.attributeDesc.value
            value = filterObject.assertionValue.value.lower()
            if attribute.lower() == "objectclass" and value.lower() == "subschema":
                schema_search = True
        if schema_search:
            dn = distinguishedname.DistinguishedName(SUBSCHEMA_DN)
            e = self.__class__(self.path, dn)
            results.append(e)

        if not schema_search:
            # The attributes the client asked for. We only build those,
            # so they are part of our cache keys as well.
            search_attributes = get_ldif_attributes(attributes)
            attributes_id = get_ldif_attributes_id(search_attributes)
            # Our token is a property that loads it from the backend on
            # every access. Resolve it once, we need it for each object.
            auth_token = self.auth_token
            # Deleted since the bind was checked, see get_bound_token().
            # Without a token no ACLs are verified.
            if auth_token is None:
                raise ldaperrors.LDAPStrongAuthRequired()
            # Part of our cache keys, so we need it before we look
            # anything up, not just for building the entries.
            verify_acls = self.ldap_verify_acls(auth_token=auth_token)
            cached_entry = None
            shared_uuids = None
            if auth_token:
                cache_key = self.gen_cache_key(filterObject, sizeLimit,
                                            timeLimit, scope)
                cached_entry = get_ldap_search_cache(auth_token, self.settings_id,
                                                    attributes_id, verify_acls,
                                                    self.client, cache_key)
                if cached_entry is None:
                    # Nothing of ours, but maybe one of our siblings ran
                    # this very search already.
                    shared_uuids = get_shared_search_cache(auth_token,
                                                    self.settings_id,
                                                    attributes_id, verify_acls,
                                                    self.client, cache_key)
            if cached_entry is not None:
                result_objects = cached_entry
            else:
                # The keys of both caches cover the whitelist, so a hit
                # is of a search without those attributes as well.
                whitelist_only = is_ldif_whitelist_only(verify_acls, auth_token)
                filterObject = self.remove_hidden(filterObject, whitelist_only)
                if filterObject is None:
                    result_uuids = []
                elif shared_uuids is not None:
                    # It brought the object data along, so building the
                    # entries below needs no backend at all.
                    result_uuids = shared_uuids
                else:
                    # Handle OTPme object search requests.
                    try:
                        result_uuids = self.search_otpme(filterText=filterText,
                                                        filterObject=filterObject,
                                                        attributes=(),
                                                        sizeLimit=sizeLimit,
                                                        timeLimit=timeLimit,
                                                        typesOnly=typesOnly,
                                                        scope=scope,
                                                        verify_acls=verify_acls)
                    except SizeLimitExceeded as e:
                        log.msg(str(e), logLevel=logging.WARNING)
                        raise ldaperrors.LDAPSizeLimitExceeded() from e

                # The attributes the filter tests that we may not see
                # everywhere. On an object where we may not see one of
                # them the filter did not match for us, see
                # filter_may_see(). Here and not in the search: a hit
                # from the shared cache comes through here as well.
                hidden_filter_attributes = []
                attribute_verifier = None
                if verify_acls:
                    attribute_verifier = otpme_acl.AttributeVerifier(auth_token)
                    hidden_filter_attributes = [x for x in
                                    self.get_filter_attributes(filterObject)
                                    if x.lower() not in self.whitelist_attributes]

                result_objects = {}
                for x_uuid in result_uuids:
                    object_dn = None
                    scope_match = False
                    try:
                        object_id = uuid_to_oid[x_uuid]
                        object_id = oid.get(object_id)
                    except Exception as e:
                        object_id = backend.get_oid(uuid=x_uuid, instance=True)

                    # Skip orphan objects.
                    if not object_id:
                        continue

                    if hidden_filter_attributes:
                        if not self.filter_may_see(object_id,
                                                hidden_filter_attributes,
                                                attribute_verifier):
                            continue

                    # Try to get entry from cache.
                    if auth_token:
                        entry = get_ldap_cache(auth_token, self.settings_id,
                                                attributes_id, verify_acls,
                                                self.client, object_id)
                        if entry:
                            object_dn = entry.dn.getText()

                    if not object_dn:
                        if object_id:
                            object_data = self.get_object(object_id,
                                                        fake_dc=self.client,
                                                        verify_acls=verify_acls,
                                                        attributes=search_attributes,
                                                        auth_token=auth_token,
                                                        attribute_verifier=attribute_verifier,
                                                        whitelist_only=whitelist_only)
                            object_dn = object_data['ldif'][0][4:]
                            object_id = object_data['read_oid']
                            object_id = oid.get(object_id)
                            object_checksum = object_data['checksum']

                            dn = distinguishedname.DistinguishedName(object_dn)

                            # Create new entry and pass on auth token and
                            # client. It gets the object data we just read,
                            # so it does not read the object again, and
                            # only the OID of the object: resolving its fs
                            # path is an index query we do not need here.
                            entry = self.__class__(None, dn, auth_token,
                                                    self.client, attributes,
                                                    object_data=object_data,
                                                    verify_acls=verify_acls,
                                                    object_id=object_id)
                            # Update cache.
                            if auth_token:
                                update_ldap_cache(auth_token, self.settings_id,
                                                attributes_id, verify_acls,
                                                self.client, object_id, entry,
                                                object_checksum)

                    if scope == "base":
                        if self.dn.getText() == object_dn:
                            scope_match = True
                    elif scope == "one":
                        if len(object_dn.split(",")) == (len(self.dn.getText().split(",")) + 1):
                            scope_match = True
                    elif scope == "sub":
                        if self.dn.getText() in object_dn:
                            scope_match = True

                    if scope_match:
                        # A tuple, not a string: with the depth printed
                        # into one, "10 ..." sorts before "3 ..." and a
                        # deep unit tree comes out in the wrong order.
                        dn_path_len = len(object_dn.split(","))
                        result_objects[(dn_path_len, object_dn)] = entry

            # Update ldap search cache.
            if auth_token:
                update_ldap_search_cache(auth_token, self.settings_id,
                                        attributes_id, verify_acls, self.client,
                                        cache_key, result_objects)
                if cached_entry is None and shared_uuids is None:
                    # We are the one who did the search, so hand it over.
                    # Coming from one of the two caches there is nothing
                    # to hand over that is not in there already.
                    update_shared_search_cache(auth_token, self.settings_id,
                                            attributes_id, verify_acls,
                                            self.client, cache_key,
                                            result_uuids)

            for key in sorted(result_objects):
                results.append(result_objects[key])

        if not ldap_cache_enabled:
            ldap_cache.clear()
            user_ldif_cache.clear()
            ldap_query_cache.clear()
            global_ldif_cache.clear()
            index_cache.invalidate(shared=False)
            search_cache.invalidate(shared=False)
            ldap_search_cache.invalidate(shared=False)
            index_search_cache.invalidate(shared=False)

        return results

def otpme_log_translate(conf):
    logger = config.logger
    try:
        debug_message = conf['debug']
    except Exception:
        debug_message = False
    try:
        message = conf['message']
    except Exception:
        message = False
    try:
        loglevel = logging.getLevelName(conf['logLevel'])
    except Exception:
        loglevel = config.loglevel

    if message:
        log_msg = message
        if debug_message:
            pass
            #if config.loglevel == "DEBUG" or config.debug_enabled:
            #    self.logger.debug(log_msg)
        else:
            if loglevel == "CRITICAL":
                logger.critical(log_msg)
            if loglevel == "ERROR":
                logger.error(log_msg)
            if loglevel == "WARNING":
                logger.warning(log_msg)
            if loglevel == "INFO":
                logger.info(log_msg)
            if loglevel == "DEBUG":
                logger.debug(log_msg)

class LDAPServerFactory(protocol.ServerFactory):
    def __init__(self, root):
        self.root = root

class OTPmeLDAPServer(ldapserver.LDAPServer):
    if config.loglevel == "DEBUG" or config.debug_enabled:
        debug = True
    else:
        debug = False

    def connectionMade(self):
        # Get peer.
        self.peer = self.transport.getPeer()

    def getRootDSE(self, request, reply):
        """ Answer a root DSE request.

        This is where a client that knows nothing about us looks first,
        so it has to be true. The one we inherit is not: it publishes
        the DN of our root entry as the naming context, which is empty,
        and it advertises the password modify extension, which we refuse
        further down.

        We name what we actually serve and nothing else. A capability we
        leave out is one we do not have -- no controls, no extensions, no
        SASL mechanisms, simple bind only.
        """
        # Our tree starts at the realm. A client may put a "dc=" of its
        # own left of it to pick an accessgroup (see split_client_dn()),
        # but that is a prefix to this context, not a context of its own.
        realm_dn = f"dc={',dc='.join(config.realm.split('.'))}"
        attributes = [
                    ("objectClass", ["top"]),
                    ("namingContexts", [realm_dn]),
                    ("subschemaSubentry", [SUBSCHEMA_DN]),
                    ("supportedLDAPVersion", ["3"]),
                    ("vendorName", ["OTPme"]),
                    ("vendorVersion", [config.my_version]),
                    ]
        reply(pureldap.LDAPSearchResultEntry(objectName="",
                                            attributes=attributes))
        return pureldap.LDAPSearchResultDone(resultCode=ldaperrors.Success.resultCode)

    def refuse_modification(self):
        """ OTPme objects cannot be changed through LDAP.

        The entry class we serve has no write methods at all, so there
        was never a way to get a change in. But ldaptor's own handlers
        do not know that: they walk into the entry, and what comes back
        is an exception the error response cannot be built from -- the
        DN as an object where it wants text. That build happens while
        the response is written, after the errback chain is done, so
        twisted logs it and nothing goes out at all. The client is left
        waiting on an answer that never comes, holding its connection.
        Say no right away instead.
        """
        msg = _("Modifying objects via LDAP is not supported.")
        raise ldaperrors.LDAPUnwillingToPerform(msg)

    def handle_LDAPAddRequest(self, request, controls, response):
        self.refuse_modification()

    def handle_LDAPDelRequest(self, request, controls, response):
        self.refuse_modification()

    def handle_LDAPModifyRequest(self, request, controls, response):
        self.refuse_modification()

    def handle_LDAPModifyDNRequest(self, request, controls, response):
        self.refuse_modification()

    def extendedRequest_LDAPPasswordModifyRequest(self, data, reply):
        """ Passwords cannot be set through LDAP either.

        The handler we inherit calls setPassword() and commit() on the
        bound entry, neither of which our entry class has, and the
        failure lands exactly where refuse_modification() describes. We
        no longer advertise the extension in the root DSE, this is for a
        client that tries it regardless.

        No berdecoder on purpose: without one ldaptor hands us the
        request value undecoded, and we have no use for it.
        """
        self.refuse_modification()

    extendedRequest_LDAPPasswordModifyRequest.oid = pureldap.LDAPPasswordModifyRequest.oid

    def handle_LDAPBindRequest(self, request, controls, response):
        if request.version != 3:
            msg = _("Version {version} not supported")
            msg = msg.format(version=request.version)
            raise ldaperrors.LDAPProtocolError(msg)

        self.checkControls(controls)

        if request.dn == '':
            # anonymous bind
            self.boundUser = None
            return pureldap.LDAPBindResponse(resultCode=0)

        dn = distinguishedname.DistinguishedName(request.dn)
        root = interfaces.IConnectedLDAPEntry(self.factory)
        d = root.lookup(dn)

        def _noEntry(fail):
            fail.trap(ldaperrors.LDAPNoSuchObject)
            return None
        d.addErrback(_noEntry)

        def _gotEntry(entry, auth):
            if entry is None:
                raise ldaperrors.LDAPInvalidCredentials

            # Pass on peer to bind entry.
            entry.peer = self.peer

            d = entry.bind(auth)
            def _cb(entry):
                self.boundUser = entry
                # No matchedDN: RFC 4511 4.1.9 has it for name errors
                # only, and ldapsearch shows one that is there with a
                # "ldap_bind: Success (0)" before every result.
                msg = pureldap.LDAPBindResponse(
                    resultCode=ldaperrors.Success.resultCode)
                return msg
            d.addCallback(_cb)
            return d
        d.addCallback(_gotEntry, request.auth)

        return d

    def handle_LDAPSearchRequest(self, request, controls, response):
        if self.boundUser is None:
            raise ldaperrors.LDAPStrongAuthRequired()
        return ldapserver.LDAPServer.handle_LDAPSearchRequest(self, request, controls, response)

    def get_bound_token(self):
        """ The token that is bound, as long as it may be used.

        A connection can stay open for days. A token that was disabled or
        deleted, or whose user was, is not to read on with it, nor one
        whose client or access group was, or that was taken out of the
        group. Asked after the lookup of the base, which has taken over
        what changed. """
        bound_user = self.boundUser
        if bound_user is None:
            raise ldaperrors.LDAPStrongAuthRequired()
        auth_token = None
        # Before the token, which may be read anew in between.
        if bound_user.auth_token_active:
            auth_token = bound_user.auth_token
        if auth_token is None:
            self.boundUser = None
            log_msg = f"Token is gone, disabled or no longer allowed through the client, dropping bind: {bound_user.dn.getText()}: {self.peer}"
            log.msg(log_msg, logLevel=logging.WARNING)
            raise ldaperrors.LDAPStrongAuthRequired()
        return auth_token

    def handle_LDAPCompareRequest(self, request, controls, response):
        """ Answer a compare: a search of one object by one value.

        The one we inherit asks for no bind and searches without a token,
        so without ACLs: anyone could guess the values of an object.
        """
        if self.boundUser is None:
            raise ldaperrors.LDAPStrongAuthRequired()
        self.checkControls(controls)
        ava = request.ava

        def got_base(base):
            # Pass on auth token.
            base.auth_token = self.get_bound_token()
            # A compare is of the whole value. For a search "*" is a
            # wildcard and a leading "!" negates, and with them a value
            # could be guessed character by character.
            value = ava.assertionValue.value
            if b"*" in value or value.startswith(b"!"):
                return []
            search_filter = pureldap.LDAPFilter_equalityMatch(
                                    attributeDesc=ava.attributeDesc,
                                    assertionValue=ava.assertionValue)
            return base.search(filterObject=search_filter,
                            scope=pureldap.LDAP_SCOPE_baseObject,
                            derefAliases=pureldap.LDAP_DEREF_neverDerefAliases)

        def search_done(entries):
            result = ldaperrors.LDAPCompareFalse
            if entries:
                result = ldaperrors.LDAPCompareTrue
            return pureldap.LDAPCompareResponse(resultCode=result.resultCode)

        def ldap_error(reason):
            # Without its message: that is the DN as an object when there
            # is no such one, see refuse_modification().
            reason.trap(ldaperrors.LDAPException)
            return pureldap.LDAPCompareResponse(
                                    resultCode=reason.value.resultCode)

        dn = distinguishedname.DistinguishedName(request.entry)
        root = interfaces.IConnectedLDAPEntry(self.factory)
        d = root.lookup(dn)
        d.addCallback(got_base)
        d.addCallback(search_done)
        d.addErrback(ldap_error)
        return d

    def _cbSearchGotBase(self, base, dn, request, response):
        """ Answer a search.

        Same as the one we inherit, except that an entry we already
        encoded is not encoded again. Building the BER tree of a result
        entry costs an object per attribute name and per attribute
        value, which for a search returning a few dozen entries is more
        work than everything else it does put together.

        Clone instead of a call to super() because ldaptor defines the
        method that sends a single entry inside _cbSearchGotBase(), so
        there is nothing to override on its own.
        """
        # Pass on auth token.
        base.auth_token = self.get_bound_token()

        requested_attributes = request.attributes
        if b"+" in requested_attributes:
            # What goes out is filtered against the names the client
            # sent, and nothing is called "+". Of the four special values
            # in RFC 4511 the filter below knows the empty list and "*",
            # not the operational attributes -- ldaptor, whose filtering
            # this is, has no concept of them. So resolve "+" to what it
            # stands for before it gets there.
            requested_attributes = [x for x in requested_attributes if x != b"+"]
            requested_attributes += [x.encode() for x in OPERATIONAL_ATTRIBUTES]
        # What we cache are the bytes for this attribute selection, and
        # the request order is the order they go out in, so the whole
        # list belongs in the key. Resolved above, so a "+" request and
        # one naming the same attributes share their payloads.
        payload_key = tuple(requested_attributes)
        send_all = True
        if requested_attributes:
            if b"*" not in requested_attributes:
                send_all = False

        # What actually went out, to tell the client below whether it got
        # everything. Counted here rather than at the search itself
        # because that is the one place every path passes, the ones
        # answered from a cache included.
        entries_sent = []

        def send_entry(entry):
            payloads = getattr(entry, "ldap_payloads", None)
            if payloads is None:
                payload = None
            else:
                payload = payloads.get(payload_key)
            if payload is None:
                if send_all:
                    entry_attributes = get_entry_attributes(entry)
                else:
                    # Values from the same place and for the same
                    # reason, see get_entry_attributes(). Through
                    # ldif_values itself, because LDAP attribute names
                    # are case insensitive and it knows that.
                    ldif_values = getattr(entry, "ldif_values", None)
                    entry_attributes = []
                    for x_attr in requested_attributes:
                        if x_attr not in entry:
                            continue
                        x_values = None
                        if ldif_values:
                            x_values = ldif_values.get(x_attr)
                        if x_values is None:
                            x_values = entry.get(x_attr)
                        entry_attributes.append((x_attr, x_values))
                result_entry = pureldap.LDAPSearchResultEntry(
                                            objectName=entry.dn.getText(),
                                            attributes=entry_attributes)
                payload = result_entry.toWire()
                if payloads is not None:
                    if len(payloads) < MAX_ENTRY_PAYLOADS:
                        payloads[payload_key] = payload
            response(CachedSearchResultEntry(payload))
            entries_sent.append(None)

        search_defer = base.search(filterObject=request.filter,
                                attributes=request.attributes,
                                scope=request.scope,
                                derefAliases=request.derefAliases,
                                sizeLimit=request.sizeLimit,
                                timeLimit=request.timeLimit,
                                typesOnly=request.typesOnly,
                                callback=send_entry)

        def search_done(_):
            # A client that hit its own size limit has to be told, or it
            # takes what it got for the whole answer -- which is how an
            # address book ends up quietly missing everyone past the
            # limit. We cut the result at sizeLimit, so having exactly
            # that many means there may well be more. Saying so when
            # there is not exactly costs the client nothing: it is the
            # same "there may be more" either way.
            if request.sizeLimit and len(entries_sent) >= request.sizeLimit:
                log_msg = f"Size limit reached: {request.sizeLimit}: {self.peer}"
                log.msg(log_msg, logLevel=logging.INFO)
                return pureldap.LDAPSearchResultDone(
                            resultCode=ldaperrors.LDAPSizeLimitExceeded.resultCode)
            return pureldap.LDAPSearchResultDone(
                            resultCode=ldaperrors.Success.resultCode)

        search_defer.addCallback(search_done)
        return search_defer

class LDAPServer(object):
    """ Class to start an LDAP server as OTPme daemon using ldaptor. """
    def __init__(self, address, port):
        self.address = address
        self.port = int(port)
        # save proctitle
        self.proctitle = setproctitle.getproctitle()
        # The one run() sets comes too late for the signal handler
        # below: a SIGTERM that arrives while this constructor is still
        # reading the tree found no logger, and the AttributeError left
        # the handler through whatever it interrupted -- so the worker
        # reported a backend failure and then did not exit at all.
        self.logger = config.logger
        # Set signal handler.
        signal.signal(signal.SIGTERM, self.signal_handler)
        signal.signal(signal.SIGINT, self.signal_handler)

        log.addObserver(otpme_log_translate)
        #log.startLogging(sys.stderr)

        path = OBJECTS_DIR
        db = LDIFTreeEntry(path)

        # FIXME: not needed anymore?
        #sys.setrecursionlimit(1000000000)

        components.registerAdapter(lambda x: x.root,
                                   LDAPServerFactory,
                                   interfaces.IConnectedLDAPEntry)
        self.reactor = None
        self.factory = LDAPServerFactory(db)
        self.factory.protocol = OTPmeLDAPServer

    def signal_handler(self, _signal, frame):
        """ Exit on signal. """
        log_msg = _("Received SIGTERM.", log=True)[1]
        self.logger.info(log_msg)
        multiprocessing.cleanup(ignore_thread=True)
        os._exit(0)

    def listen(self, use_ssl=False, cert=None, key=None,
        ssl_context=None, listen_socket=None):
        """ Start listening.

        With more than one ldapd process both the socket and the SSL
        context are made before they are forked: the socket because
        binding a port below 1024 needs privileges the workers do not
        have anymore, the context so the private key does not have to
        stay on disk while they start up.
        """
        from twisted.internet import ssl
        from twisted.internet import reactor

        # FIXME: also implement StartTLS?
        # https://twistedmatrix.com/documents/12.0.0/core/howto/ssl.html
        # https://twistedmatrix.com/documents/14.0.0/core/howto/ssl.html
        if use_ssl and not (cert and key) and not ssl_context:
            msg = _("'use_ssl' requires 'cert' and 'key'.")
            raise OTPmeException(msg)

        from otpme.lib import net
        listen_uri = net.format_socket_uri("tcp", self.address, self.port)
        if use_ssl:
            new_proctitle = f"{self.proctitle} ListenSSL: {listen_uri}"
            if ssl_context is None:
                ssl_context = ssl.DefaultOpenSSLContextFactory(privateKeyFileName=key,
                                                            certificateFileName=cert)
        else:
            new_proctitle = f"{self.proctitle} Listen: {listen_uri}"
            ssl_context = None

        if listen_socket is not None:
            factory = self.factory
            if ssl_context:
                # listenSSL() wraps the factory for us, adoptStreamPort()
                # hands us a plain TCP port and leaves that to us.
                factory = TLSMemoryBIOFactory(ssl_context, False, factory)
            # adoptStreamPort() takes its own copy of the descriptor. We
            # keep ours open: our parent hands us the very same socket
            # again when it has to start us over.
            reactor.adoptStreamPort(listen_socket.fileno(),
                                    listen_socket.family,
                                    factory)
        elif ssl_context:
            reactor.listenSSL(port=self.port,
                            factory=self.factory,
                            interface=self.address,
                            contextFactory=ssl_context)
        else:
            reactor.listenTCP(port=self.port,
                            factory=self.factory,
                            interface=self.address)

        setproctitle.setproctitle(new_proctitle)
        self.reactor = reactor

    def run(self):
        """ Start LDAP server. """
        from otpme.lib import log
        if not self.reactor:
            msg = _("You need to call listen() first.")
            raise OTPmeException(msg)
        # Handle multiprocessing stuff.
        multiprocessing.atfork(ignore_thread=True, quiet=True)
        # Setup logger.
        self.logger = log.setup_logger(pid=True)
        # FIXME: we need this?
        from otpme.lib.extensions import utils
        extensions = utils.load_extensions(config.extensions)
        for _e in extensions:
            _e.preload()
        # Start.
        self.reactor.run()

    def stop(self):
        """ Stop LDAP server. """
        self.reactor.stop()

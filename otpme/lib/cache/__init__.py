# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time
import pprint
import fnmatch

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {name}")
        msg = msg.format(name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import re
from otpme.lib import config
from otpme.lib import locking
from otpme.lib import multiprocessing
from otpme.lib.cache.lru import LRUCache
from otpme.lib.cache.funccache import FuncCache

from otpme.lib.exceptions import *

ACL_CACHE = "acl"
PROCESS_CACHE = "instance"

ACL_CACHE_LOCK_TYPE = "cache.acl"
LIST_CACHE_LOCK_TYPE = "cache.list"

default_callback = config.get_callback()

last_checksum_test = {}

REGISTER_BEFORE = []
REGISTER_AFTER = []

modules = [
        'otpme.lib.cache.redis',
        'otpme.lib.cache.dogpile',
        'otpme.lib.cache.memcached',
        ]

def register():
    """ Register modules. """
    from otpme.lib.register import _register_modules
    # Register lock types.
    locking.register_lock_type(ACL_CACHE_LOCK_TYPE, module=__file__)
    locking.register_lock_type(LIST_CACHE_LOCK_TYPE, module=__file__)
    # Register shared objects.
    multiprocessing.register_shared_dict("acl_cache")
    multiprocessing.register_shared_dict("acl_cache_clear_queue")
    multiprocessing.register_shared_dict("function_cache_clear_trigger")
    # Register cache modules.
    _register_modules(modules)

# All modified (cached) instances.
modified_objects = {}
modified_objects_cache = {}

# Function/method caches.
search_cache = FuncCache(name="search_cache",
                        default_cache="default",
                        copy_cache=True)
pass_hash_cache = FuncCache(name="pass_hash_cache",
                            default_cache="default",
                            copy_cache=True,
                            maxsize=40960,
                            shared=True)
ldap_schema_cache = FuncCache(name="ldap_schema_files",
                            default_cache="default")
oid_from_path_cache = FuncCache(name="oid_from_path_cache",
                                default_cache="default")
index_cache = FuncCache(name="index_cache",
                        default_cache="default",
                        ignore_args=['session'],
                        ignore_classes=['OTPmeOid'])
index_search_cache = FuncCache(name="index_search_cache",
                        default_cache="default",
                        ignore_args=['session'],
                        ignore_classes=['OTPmeOid'],
                        copy_cache=True)
# Methods to configure on init().
ldif_cache = FuncCache(name="ldif_cache",
                    default_cache="default")
config_cache = FuncCache(name="config_cache",
                        default_cache="default")
#instance_cache = FuncCache(name="instance_cache")
index_acl_cache = FuncCache(name="index_acl_cache",
                            default_cache="default")
ldap_search_cache = FuncCache(name="ldap_search_cache",
                            default_cache="default")
supported_acls_cache = FuncCache(name="supported_acls",
                                default_cache="default")
decode_acl_cache = FuncCache(name="decoded_acls",
                                default_cache="default")
unit_members_cache = FuncCache(name="unit_members",
                            default_cache="default",
                            clear_on_object_types=config.tree_object_types)
object_list_cache = FuncCache(name="object_list_cache",
                            default_cache="default",
                            clear_on_object_types=config.tree_object_types)
assigned_role_cache = FuncCache(name="assigned_role",
                            shared=True,
                            default_cache="default",
                            clear_on_object_types=['token', 'role', 'accessgroup'])
assigned_device_cache = FuncCache(name="assigned_device",
                            shared=True,
                            default_cache="default",
                            clear_on_object_types=['device', 'role', 'group', 'accessgroup', 'share'])
assigned_host_cache = FuncCache(name="assigned_host",
                            shared=True,
                            default_cache="default",
                            clear_on_object_types=['host', 'role', 'group', 'accessgroup', 'share'])
assigned_token_cache = FuncCache(name="assigned_token",
                            shared=True,
                            default_cache="default",
                            clear_on_object_types=config.tree_object_types)
user_tokens_cache = FuncCache(name="user_tokens",
                            shared=True,
                            default_cache="default",
                            clear_on_object_types=['user', 'token', 'role', 'accessgroup'])

# Get cache handler.
process_cache = LRUCache()

caches = []

def enable():
    """ Enable caches. """
    from otpme.lib import config
    config.cache_enabled = True

def disable():
    """ Disable cache. """
    from otpme.lib import config
    config.cache_enabled = False

def init():
    """ Init caches. """
    from otpme.lib import config
    global caches
    global ldif_cache
    global config_cache
    #global instance_cache
    global index_acl_cache
    global ldap_search_cache
    global object_list_cache
    global index_search_cache
    global user_tokens_cache
    global assigned_role_cache
    global assigned_host_cache
    global assigned_token_cache
    global decode_acl_cache
    global supported_acls_cache
    global assigned_device_cache
    ## Add instance cache with per object type caching.
    #def get_object_type(func_args, func_kwargs):
    #    """ Get object type from function args. """
    #    try:
    #        object_type = func_kwargs['object_type']
    #    except:
    #        try:
    #            object_id = func_kwargs['object_id']
    #        except:
    #            msg = _("Unable to find object ID.")
    #            raise NoMatch(msg)
    #        try:
    #            object_type = object_id.object_type
    #        except:
    #            msg = _("Unable to find object type in func args.")
    #            raise NoMatch(msg)
    #    return object_type

    #object_caches = {}
    #for x in config.cache_objects:
    #    maxsize = config.cache_objects[x]
    #    # Caching disabled for this object type.
    #    if maxsize is False:
    #        continue
    #    object_caches[x] = {}
    #    object_caches[x]['maxsize'] = maxsize
    #    object_caches[x]['cache_type'] = "lru"
    #    object_caches[x]['ignore_classes'] = ['OTPmeBaseObject', 'OTPmeOid']
    #instance_cache._cache_kwargs['caches'] = object_caches
    #instance_cache._cache_kwargs['cache_name_func'] = get_object_type

    # Add search cache with separate cache for tree, data and session objects.
    def get_cache_name(func_args, func_kwargs):
        """ Get object type from function args to build cache name. """
        try:
            object_type = func_kwargs['object_type']
        except Exception:
            object_type = None
        if not object_type:
            msg = _("Unable to find object type in function args.")
            raise NoMatch(msg)
        cache_name = None
        if object_type == "session":
            cache_name = object_type
        elif object_type in config.tree_object_types:
            cache_name = "tree_object"
        else:
            cache_name = "data_object"
        return cache_name

    object_caches = {}
    object_caches['session'] = {}
    object_caches['session']['cache_type'] = "lru"
    object_caches['session']['ignore_args'] = ["session"]
    object_caches['session']['ignore_classes'] = ["OTPmeOid"]
    object_caches['data_object'] = {}
    object_caches['data_object']['cache_type'] = "lru"
    object_caches['data_object']['ignore_args'] = ["session"]
    object_caches['data_object']['ignore_classes'] = ["OTPmeOid"]
    object_caches['tree_object'] = {}
    object_caches['tree_object']['cache_type'] = "lru"
    object_caches['tree_object']['ignore_args'] = ["session"]
    object_caches['tree_object']['ignore_classes'] = ["OTPmeOid"]
    search_cache._cache_kwargs['caches'] = object_caches
    search_cache._cache_kwargs['cache_name_func'] = get_cache_name
    index_search_cache._cache_kwargs['caches'] = object_caches
    index_search_cache._cache_kwargs['cache_name_func'] = get_cache_name

    # LDAP search cache used in ldaptor. The key includes the bind's
    # auth_token UUID and the OTPme-client (dc=<client> from the bind
    # DN) so two distinct binds cannot share a cached result set --
    # without that isolation, user A's privileged search would
    # surface verbatim for user B's next equivalent query, leaking
    # DN/uid/cn/displayName/entryUUID of objects B has no view-ACL
    # on. Anonymous binds (auth_token=None) keep sharing among each
    # other, which is fine because they have identical privileges.
    def get_uniq_method_name(cls, func_name, func_args, func_kwargs):
        """ Get uniq class name. """
        auth_token_uuid = None
        auth_token = getattr(cls, "auth_token", None)
        if auth_token is not None:
            auth_token_uuid = getattr(auth_token, "uuid", None)
        client = getattr(cls, "client", None)
        method_id = (f"{cls.__module__}.{cls.__class__.__name__}().{func_name}()"
                     f"|t={auth_token_uuid}|c={client}")
        return method_id
    ldap_search_cache.cache_key_func = get_uniq_method_name
    ldap_search_cache._cache_kwargs['copy_cache'] = True
    #ldap_search_cache._cache_kwargs['ignore_classes'] = ['OTPmeBaseObject']

    # Add ACL cache with separate per object UUID.
    def get_cache_name(func_args, func_kwargs):
        """ Get object UUID function args to build cache name. """
        cache_name = func_kwargs['o_uuid']
        return cache_name
    index_acl_cache._cache_kwargs['cache_name_func'] = get_cache_name
    index_acl_cache._cache_kwargs['ignore_args'] = ['session', 'acl_class']

    # Add list cache with separate cache for tree, data and session objects.
    def get_uniq_method_name(cls, func_name, func_args, func_kwargs):
        """ Get uniq class name. """
        object_type = func_args[0]
        method_id = f"{cls.__module__}:{cls.__class__.__name__}:{func_name}:{object_type}"
        return method_id
    def get_cache_name(func_args, func_kwargs):
        """ Get object type from function args to build cache name. """
        object_type = func_args[0]
        return object_type
    object_list_cache.cache_key_func = get_uniq_method_name
    object_list_cache._cache_kwargs['cache_name_func'] = get_cache_name

    # Add object list caches.
    def get_uniq_method_name(cls, func_name, func_args, func_kwargs):
        """ Get uniq class name. Avoid whitespace so the key is usable with
        memcached (the memcached protocol rejects keys containing whitespace
        or control characters). """
        method_id = f"{cls.oid.full_oid}|{cls.__module__}.{cls.__class__.__name__}.{func_name}"
        return method_id
    # LDIF cache.
    ldif_cache.cache_key_func = get_uniq_method_name
    ldif_cache._cache_kwargs['ignore_args'] = ['callback']
    ldif_cache._cache_kwargs['ignore_classes'] = ['OTPmeBaseObject']
    # Config cache.
    config_cache.cache_key_func = get_uniq_method_name
    config_cache._cache_kwargs['ignore_args'] = ['callback']
    config_cache._cache_kwargs['ignore_classes'] = ['OTPmeBaseObject']
    # Supported ACLs cache.
    supported_acls_cache.cache_key_func = get_uniq_method_name
    supported_acls_cache._cache_kwargs['ignore_args'] = ['callback']
    supported_acls_cache._cache_kwargs['ignore_classes'] = ['OTPmeBaseObject']
    # Assigned role cache.
    user_tokens_cache.cache_key_func = get_uniq_method_name
    user_tokens_cache._cache_kwargs['ignore_args'] = ['callback']
    user_tokens_cache._cache_kwargs['ignore_classes'] = ['OTPmeBaseObject']
    # Assigned role cache.
    assigned_role_cache.cache_key_func = get_uniq_method_name
    assigned_role_cache._cache_kwargs['ignore_args'] = ['callback']
    assigned_role_cache._cache_kwargs['ignore_classes'] = ['OTPmeBaseObject']
    # Assigned host cache.
    assigned_host_cache.cache_key_func = get_uniq_method_name
    assigned_host_cache._cache_kwargs['ignore_args'] = ['callback']
    assigned_host_cache._cache_kwargs['ignore_classes'] = ['OTPmeBaseObject']
    # Assigned device cache.
    assigned_device_cache.cache_key_func = get_uniq_method_name
    assigned_device_cache._cache_kwargs['ignore_args'] = ['callback']
    assigned_device_cache._cache_kwargs['ignore_classes'] = ['OTPmeBaseObject']
    # Assigned token cache.
    assigned_token_cache.cache_key_func = get_uniq_method_name
    assigned_token_cache._cache_kwargs['ignore_args'] = ['callback']
    assigned_token_cache._cache_kwargs['ignore_classes'] = ['OTPmeBaseObject']
    # Unit members cache.
    unit_members_cache.cache_key_func = get_uniq_method_name
    unit_members_cache._cache_kwargs['ignore_args'] = ['callback']
    unit_members_cache._cache_kwargs['ignore_classes'] = ['OTPmeBaseObject']

    # All caches to clear on flush().
    caches = [
            ldif_cache,
            index_cache,
            search_cache,
            #instance_cache,
            # ACL cache gets cleared by UUID and expiry.
            #index_acl_cache,
            pass_hash_cache,
            user_tokens_cache,
            object_list_cache,
            ldap_schema_cache,
            index_search_cache,
            unit_members_cache,
            oid_from_path_cache,
            assigned_host_cache,
            assigned_role_cache,
            assigned_token_cache,
            assigned_device_cache,
            supported_acls_cache,
            decode_acl_cache,
            ]

def add_instance(instance, invalidate=True, notify=True):
    """ Update the instance cache of this process.

    There is no cache of instances between processes. There was one,
    pickled into the shared cache; it was too slow to be read and has
    not been for a long time.

    <notify> is whether the other processes are told to drop their
    caches as well. See add_modified_object() for when they are not.
    """
    from otpme.lib import config
    if not instance.oid:
        msg = _("Unable to add object without OID: {instance}")
        msg = msg.format(instance=instance)
        raise OTPmeException(msg)
    if not instance.oid.read_oid:
        msg = _("Unable to add object without read OID: {instance_oid}")
        msg = msg.format(instance_oid=instance.oid)
        raise OTPmeException(msg)
    if not instance.oid.full_oid:
        msg = _("Unable to add object without full OID: {instance_oid}")
        msg = msg.format(instance_oid=instance.oid)
        raise OTPmeException(msg)
    read_oid = instance.oid.read_oid
    full_oid = instance.oid.full_oid
    object_type = instance.type
    object_checksum = instance.checksum

    if invalidate:
        ## Clear object cache.
        #instance_cache.invalidate(object_type)
        # Clear search cache.
        index_cache.invalidate(shared=notify)
        search_cache.invalidate(shared=notify)
        index_search_cache.invalidate(shared=notify)
        if object_type in config.tree_object_types:
            # Clear ldif cache.
            ldif_cache.invalidate(shared=notify)
            # Clear LDAP cache.
            ldap_search_cache.invalidate(shared=notify)

    # Whether this process keeps instances of its own is asked here
    # and not at the top: the invalidation above has to happen either
    # way, or a process that writes objects without using caches
    # leaves everybody else holding stale ones.
    if not config.cache_enabled:
        return

    # Check current cache object checksum.
    try:
        old_checksum = process_cache[read_oid]['CHECKSUM']
    except Exception:
        old_checksum = None

    # Update process cache.
    update_process_cache = False
    if object_checksum != old_checksum:
        update_process_cache = True

    if read_oid not in process_cache:
        update_process_cache = True

    if update_process_cache:
        new_instance_cache = {
                             'OID'                  : full_oid,
                             'TYPE'                 : instance.type,
                             'INSTANCE'             : instance,
                             'CHECKSUM'             : object_checksum,
                            }
        process_cache[read_oid] = new_instance_cache

def get_instance(object_id, cache_type=None):
    """ Get instance from object cache. """
    from otpme.lib import config
    from otpme.lib import backend
    global last_checksum_test
    read_oid = object_id.read_oid

    # Asked before config.cache_enabled, because this is not a cache.
    # It is what this process changed and has not written yet, and
    # handing out the version that is still on disk instead would lose
    # the change. A process that runs without caches -- a migration
    # script, say -- would otherwise read its own work back stale.
    instance = get_modified_object(object_id)
    if instance:
        return instance

    if not config.cache_enabled:
        return
    logger = config.logger

    # Instances are cached in this process and nowhere else.
    if cache_type and cache_type != PROCESS_CACHE:
        return

    # Try to get instance cache entry.
    try:
        cache_entry = process_cache[read_oid]
    except Exception:
        return

    check_checksum = True
    if config.cache_update_interval > 0:
        try:
            last_checksum_test_time = last_checksum_test[object_id]
        except KeyError:
            pass
        else:
            now = time.time()
            check_age = now - last_checksum_test_time
            if check_age <= config.cache_update_interval:
                check_checksum = False

    object_outdated = False
    if check_checksum:
        # Get checksums of cached object.
        try:
            cached_checksum = cache_entry['CHECKSUM']
        except Exception:
            return None
        last_checksum_test[object_id] = time.time()
        object_checksum = backend.get_checksum(object_id)
        if cached_checksum != object_checksum:
            object_outdated = True

    if object_outdated:
        try:
            process_cache.pop(read_oid)
        except Exception:
            pass
        return None

    if config.debug_level("object_caching") > 0:
        log_msg = _("Reading object from memory cache: {read_oid}", log=True)[1]
        log_msg = log_msg.format(read_oid=read_oid)
        logger.info(log_msg)

    # Get instance from cache entry.
    instance = cache_entry['INSTANCE']

    if object_id.read_oid != instance.oid.read_oid:
        return None

    return instance

def add_acl(object_uuid, token_uuid, acl, status):
    """ Add ACL status to cache. """
    try:
        object_acl_cache = multiprocessing.acl_cache[object_uuid]
    except Exception:
        object_acl_cache = {}
    try:
        token_acl_cache = object_acl_cache[token_uuid]
    except Exception:
        token_acl_cache = {}

    token_acl_cache[acl] = status
    object_acl_cache[token_uuid] = token_acl_cache
    multiprocessing.acl_cache[object_uuid] = object_acl_cache

def get_acl(object_uuid, token_uuid, acl):
    """ Get object ACL result from cache. """
    # Make sure outdated ACL caches are removed.
    clear_outdated_acl_cache()
    try:
        object_acl_cache = multiprocessing.acl_cache[object_uuid]
    except Exception:
        object_acl_cache = {}
    try:
        access_status = object_acl_cache[token_uuid][acl]
    except Exception:
        access_status = None
    return access_status

def outdate_acl_cache(object_uuid=None, token_uuid=None):
    """ Make sure ACL caches are cleared. """
    multiprocessing.add_to_clear_queue(multiprocessing.acl_cache_clear_queue,
                                        [object_uuid, token_uuid])

def clear_outdated_acl_cache():
    """ Remove outdated ACL from cache. """
    lock = locking.acquire_lock(lock_type=ACL_CACHE_LOCK_TYPE, lock_id="clear")
    try:
        queue = multiprocessing.acl_cache_clear_queue
        for clear_entry in multiprocessing.drain_clear_queue(queue):
            object_uuid = clear_entry[0]
            token_uuid = clear_entry[1]
            clear_acl_cache(object_uuid=object_uuid, token_uuid=token_uuid)
    finally:
        lock.release_lock()

def clear_acl_cache(object_uuid=None, token_uuid=None):
    """ Clear objects ACL cache. """
    if object_uuid:
        object_uuids = [object_uuid]
    else:
        object_uuids = list(multiprocessing.acl_cache)

    for uuid in object_uuids:
        if token_uuid:
            try:
                object_acl_cache = multiprocessing.acl_cache[uuid]
            except Exception:
                object_acl_cache = {}
            try:
                object_acl_cache.pop(token_uuid)
            except Exception:
                pass
            multiprocessing.acl_cache[uuid] = object_acl_cache
        else:
            try:
                multiprocessing.acl_cache.pop(uuid)
            except Exception:
                pass

def dump_acl_cache(object_id=None, search_regex=None):
    """ Dump ACL cache. """
    from otpme.lib import backend
    data = {}
    for uuid in multiprocessing.acl_cache:
        object_oid = backend.get_oid(uuid)
        if object_id:
            if object_oid != object_id:
                continue
        if search_regex:
            search_re = re.compile(fnmatch.translate(search_regex))
            if not search_re.match(object_oid):
                continue
        acls = {}
        for acl_uuid in multiprocessing.acl_cache[uuid]:
            acl_oid = backend.get_oid(acl_uuid)
            acl_data = multiprocessing.acl_cache[uuid][acl_uuid]
            acls[acl_oid] = acl_data
        data[object_oid] = acls

    dump_data = pprint.pformat(data)
    return dump_data

def add_modified_object(o):
    """ Add modified object to cache.

    The change is in the memory of this process and nowhere else, so
    only our own caches are dropped. Telling the others now tells them
    nothing: what they would read is still the old state. They are told
    when it is stored -- by commit() after the index is committed, by
    write_config() without a transaction, and by index_add(). This was
    a trigger for five caches on every change of an object, about half
    of all cache invalidations of a mass add (measured 2026-11-21).

    An offline object is written past all of that, so it still tells.
    """
    read_oid = o.oid.read_oid
    proc_id = multiprocessing.get_id()
    if not proc_id in modified_objects:
        modified_objects[proc_id] = []
    if not proc_id in modified_objects_cache:
        modified_objects_cache[proc_id] = {}
    if not read_oid in modified_objects[proc_id]:
        modified_objects[proc_id].append(read_oid)
    modified_objects_cache[proc_id][read_oid] = o
    add_instance(instance=o, notify=bool(o.offline))

def get_modified_object(object_id):
    """ Get cached (modified) object. """
    global modified_objects_cache
    read_oid = object_id.read_oid
    proc_id = multiprocessing.get_id()
    try:
        o = modified_objects_cache[proc_id][read_oid]
    except Exception:
        return
    return o

def remove_modified_object(object_id):
    """ Get cached object. """
    global modified_objects
    global modified_objects_cache
    read_oid = object_id.read_oid
    proc_id = multiprocessing.get_id()
    try:
        modified_objects[proc_id].remove(read_oid)
    except Exception:
        pass
    try:
        modified_objects_cache[proc_id].pop(read_oid)
    except Exception:
        pass
    clear(object_id=object_id, cache_type=PROCESS_CACHE, keep_modified=False)

def flush(commit=True, callback=default_callback, quiet=True):
    """ Clear all method caches. """
    from otpme.lib import oid
    from otpme.lib import config
    from otpme.lib import backend
    global modified_objects
    global modified_objects_cache

    logger = config.logger

    if not quiet:
        log_msg = _("Flushing caches...", log=True)[1]
        logger.debug(log_msg)

    proc_id = multiprocessing.get_id()
    try:
        _modified_objects = modified_objects[proc_id]
    except Exception:
        _modified_objects = []

    # Write changed objects.
    for x in list(_modified_objects):
        object_id = oid.get(x)
        o = get_modified_object(object_id)
        remove_modified_object(object_id)
        if not o:
            continue
        if commit:
            if not o._modified:
                continue
            log_msg = _("Writing modified object: {o}", log=True)[1]
            log_msg = log_msg.format(o=o)
            logger.debug(log_msg)
            # Without a transaction each object is written on its own,
            # and one that fails must not keep the others from being
            # written. Within one, the transaction has to be aborted as
            # a whole, so it is told.
            try:
                write_status = o._write(callback=callback)
            except MaintenanceMode as e:
                if backend.get_transaction():
                    raise
                write_status = False
                log_msg = _("Not writing modified object: {o}: {error}", log=True)[1]
                log_msg = log_msg.format(o=o, error=e)
                logger.warning(log_msg)
            if write_status is False:
                # What is in memory was not stored. Nobody is to read
                # it or write it later as if it were.
                clear(object_id=o.oid, cache_type=PROCESS_CACHE, keep_modified=False)
        else:
            log_msg = _("Discarding changes of modified object: {o}", log=True)[1]
            log_msg = log_msg.format(o=o)
            logger.debug(log_msg)
            clear(object_id=o.oid, cache_type=PROCESS_CACHE, keep_modified=False)

    # Flush caches.
    for x in caches:
        if config.debug_level("cache_flushing") > 0:
            log_msg = _("Flushing cache: {x_name}", log=True)[1]
            log_msg = log_msg.format(x_name=x.name)
            logger.debug(log_msg)
        x.invalidate()

def clear(object_id=None, object_type=None, cache_type=None, keep_func_caches=False,
    keep_modified=True, quiet=True):
    """ Clear caches. """
    from otpme.lib import oid
    from otpme.lib import config
    global caches
    logger = config.logger
    if not quiet:
        log_msg = _("Clearing caches...", log=True)[1]
        logger.debug(log_msg)

    # Flush caches.
    if object_type is None:
        if object_id:
            object_type = object_id.object_type

    if not keep_func_caches:
        for x in caches:
            if object_type:
                if not x.clear_on_object_types:
                    continue
                if object_type not in x.clear_on_object_types:
                    continue
            if config.debug_level("cache_flushing") > 0:
                log_msg = _("Flushing cache: {x_name}", log=True)[1]
                log_msg = log_msg.format(x_name=x.name)
                logger.debug(log_msg)
            x.invalidate()

    # "all" is what backend.outdate_object() is called with after a
    # write, a rename and a delete, and it means what it says. It used
    # to be taken for the name of one cache, which no cache has, so
    # exactly those calls cleared no instance at all.
    clear_cache_types = [
                        PROCESS_CACHE,
                        ACL_CACHE,
                        ]
    if cache_type is not None and cache_type != "all":
        clear_cache_types = [cache_type]

    if object_id is None:
        if ACL_CACHE in clear_cache_types:
            clear_acl_cache()
            if len(clear_cache_types) == 1:
                return

    # Get OIDs to clear.
    object_ids = []
    if object_id is not None:
        object_ids.append(object_id)
    else:
        if PROCESS_CACHE in clear_cache_types:
            for x in dict(process_cache):
                x_oid = oid.get(x)
                if x_oid in object_ids:
                    continue
                object_ids.append(x_oid)

    caches_cleared = {}
    clean_success = False
    for x_oid in object_ids:
        # Clear process cache.
        if PROCESS_CACHE in clear_cache_types:
            clear_instance = True
            # Keep modified object (e.g. used in running job).
            if keep_modified:
                try:
                    cache_entry = process_cache[x_oid.read_oid]
                    x_instance = cache_entry['INSTANCE']
                    if x_instance._modified:
                        clear_instance = False
                except KeyError:
                    clear_instance = False
            if clear_instance:
                try:
                    process_cache.pop(x_oid.read_oid)
                    try:
                        caches_cleared[PROCESS_CACHE] += 1
                    except Exception:
                        caches_cleared[PROCESS_CACHE] = 1
                    clean_success = True
                except KeyError:
                    pass

    if clean_success:
        if config.debug_level("cache_flushing") > 0:
            for x_cache in caches_cleared:
                x_count = caches_cleared[x_cache]
                log_msg = _("Cleared {x_count} objects from {x_cache} cache.", log=True)[1]
                log_msg = log_msg.format(x_count=x_count, x_cache=x_cache)
                logger.debug(log_msg)
    return clean_success

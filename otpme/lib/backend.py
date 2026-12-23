# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time
import json
import pprint
from typing import List
from typing import Union
from functools import wraps

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import oid
from otpme.lib import stuff
from otpme.lib import cache
from otpme.lib import config
from otpme.lib import locking
from otpme.lib import otpme_acl
from otpme.lib import maintenance
from otpme.lib import multiprocessing
from otpme.lib.cache import ldif_cache
#from otpme.lib.locking import oid_lock
from otpme.lib.cache import search_cache
from otpme.lib.typing import match_typing
from otpme.lib.cache import decode_acl_cache
from otpme.lib.cache import ldap_search_cache
from otpme.lib.cache import index_search_cache
from otpme.lib.job.callback import JobCallback
from otpme.lib.classes.object_config import ObjectConfig

from otpme.lib.exceptions import *

#OID_LOCK_TYPE = "oid"
SYNC_MAP_LOCK_TYPE = "sync_map"

#locking.register_lock_type(OID_LOCK_TYPE, module=__file__)
locking.register_lock_type(SYNC_MAP_LOCK_TYPE, module=__file__)

instance_cache_read_times = {}
multiprocessing.register_shared_dict("sync_map")
multiprocessing.register_shared_dict("sync_map_cache_clear_queue")
# The objects ldapd has to drop from its caches. See outdate_ldap_object().
# Cleared on start: the times in it are monotonic, which starts over
# after a reboot.
multiprocessing.register_shared_dict("ldap_outdated_objects", clear=True)
# Search results the ldapd processes share, so what one of them looked
# up the others do not have to. Written and read in otpme/lib/ldap/server.py,
# registered here because outdate_ldap_object() has to throw it away.
multiprocessing.register_shared_dict("ldap_shared_queries", clear=True)
# The search bases the ldapd processes resolved. Same reason, see
# LDIFTreeEntry.lookup().
multiprocessing.register_shared_dict("ldap_shared_lookups", clear=True)

# Counts every object we put into the dict above. Readers only have to
# read this one key to know whether there is anything to do for them.
LDAP_OUTDATED_COUNTER_KEY = "cache_clear_counter"
# Up to which time we removed entries of the dict. A reader that fell
# behind further than this cannot know what it missed.
LDAP_OUTDATED_PRUNED_KEY = "cache_clear_pruned"
# How long an entry has to stay in the dict. Way above the moment to
# moment lag of a busy ldapd, it looks once per request.
LDAP_OUTDATED_MAX_AGE = 900
# Cleaning up reads the whole dict, so we only do it every N changes.
LDAP_OUTDATED_PRUNE_EVERY = 250

default_callback = config.get_callback()

_index = config.get_index_module()
drop = getattr(_index, "drop")
command = getattr(_index, "command")
is_available = getattr(_index, "is_available")

from otpme.lib.backends.file.file import read
from otpme.lib.backends.file.file import write
from otpme.lib.backends.file.file import rename
from otpme.lib.backends.file.file import delete
from otpme.lib.backends.file.file import get_oid
from otpme.lib.backends.file.file import get_uuid
from otpme.lib.backends.file.file import index_dump
from otpme.lib.backends.file.file import index_restore
from otpme.lib.backends.file.file import index_search
from otpme.lib.backends.file.file import fast_index_lookup
from otpme.lib.backends.file.file import object_exists
from otpme.lib.backends.file.file import get_last_used
from otpme.lib.backends.file.file import set_last_used
from otpme.lib.backends.file.file import set_last_used_times
from otpme.lib.backends.file.file import get_last_used_times
from otpme.lib.backends.file.file import clear_index_caches
from otpme.lib.backends.file.file import register_object_type as _register_object_type

# Imports to be used by other modules.
from otpme.lib.backends.file.file import index_add
from otpme.lib.backends.file.file import index_del
from otpme.lib.backends.file.file import index_get
from otpme.lib.backends.file.file import index_fix
from otpme.lib.backends.file.file import get_data_dir
from otpme.lib.backends.file.file import get_site_dir
from otpme.lib.backends.file.file import get_object_dir
from otpme.lib.backends.file.file import get_unit_fs_path
from otpme.lib.backends.file.file import get_config_paths
from otpme.lib.backends.file.file import register_data_dir
from otpme.lib.backends.file.file import config_path_getter
from otpme.lib.backends.file.file import register_object_dir
from otpme.lib.backends.file.file import index_rebuild_object
from otpme.lib.backends.file.file import rebuild_object_index
from otpme.lib.backends.file.file import get_object_path_settings
from otpme.lib.backends.file.transaction import transaction
from otpme.lib.backends.file.transaction import get_transaction
from otpme.lib.backends.file.transaction import end_transaction
from otpme.lib.backends.file.transaction import begin_transaction
from otpme.lib.backends.file.transaction import abort_transaction
from otpme.lib.backends.file.transaction import replay_transactions
from otpme.lib.backends.file.transaction import get_file_transactions
from otpme.lib.backends.file.transaction import get_object_transactions

object_type_map = {}

def init(*args, **kwargs):
    from otpme.lib.backends.file.file import init
    return init(*args, **kwargs)

def atfork():
    from otpme.lib.backends.file.file import atfork
    return atfork()

def cleanup():
    from otpme.lib.backends.file.file import cleanup
    return cleanup()

def handle_daemon_shutdown():
    """ Decorator to handle daemon shutdown behavior. """
    def wrapper(func):
        @wraps(func)
        def wrapped(*args, **kwargs):
            if config.daemon_shutdown:
                os._exit(0)
            result = func(*args, **kwargs)
            return result
        return wrapped
    return wrapper

@match_typing
def register_object_type(
    object_type: str,
    class_getter: object=None,
    class_getter_args: Union[dict,None]=None,
    tree_object: bool=True,
    path_getter: object=None,
    oid_getter: object=None,
    index_rebuild_func: object=None,
    dir_name_extension: Union[str,None]=None
    ):
    """ Register object type to be created by get_object(). """
    global object_type_map

    if object_type in object_type_map:
        msg = _("Object type already registered: {object_type}")
        msg = msg.format(object_type=object_type)
        raise OTPmeException(msg)

    try:
        class_config = object_type_map[object_type]
    except Exception:
        class_config = {}

    if class_config:
        msg = _("Object already registered.")
        raise OTPmeException(msg)

    # Add object class config.
    class_config = {
        'class_getter'  : class_getter,
        'getter_args'   : class_getter_args,
        }
    object_type_map[object_type] = class_config
    # Register for file backend.
    if path_getter:
        _register_object_type(object_type=object_type,
                            tree_object=tree_object,
                            path_getter=path_getter,
                            oid_getter=oid_getter,
                            index_rebuild_func=index_rebuild_func,
                            dir_name_extension=dir_name_extension)

@match_typing
def get_class_getter(object_type: str):
    """ Get object class getter by type. """
    try:
        getter_args = object_type_map[object_type]['getter_args']
    except KeyError:
        getter_args = None
    try:
        class_getter = object_type_map[object_type]['class_getter']
    except KeyError:
        return
    return class_getter, getter_args

def replay_before_change(*object_ids):
    """ Replay leftover transactions, and refuse to change what they hold.

    A transaction whose replay failed stays, and it is older than the
    change asked for now. Let through, that change would be overwritten
    with the older state the moment the replay succeeds. So the object
    is refused until it did -- which happens by itself on the next try,
    once whatever made it fail (a full disk, say) is fixed.
    """
    blocked_objects = replay_transactions()
    if not blocked_objects:
        return
    for object_id in object_ids:
        if object_id.read_oid not in blocked_objects:
            continue
        msg = _("Object has a transaction that could not be replayed: {object_id}")
        msg = msg.format(object_id=object_id)
        raise OTPmeException(msg)

# xxxxxxxxxxxxxxxxxxxx
# FIXME: add parameter "cache_object=False" to prevent object from beeing cached!?
#@oid_lock(args_oid_pos=[0])
@match_typing
def read_config(
    object_id: oid.OTPmeOid,
    parameters: Union[list,None]=None,
    checksum_only: bool=False,
    decrypt: bool=True
    ):
    """ Read object config from backend. """
    # Get logger.
    if parameters is None:
        parameters = []
    logger = config.logger
    # Replay any leftover transaction.
    replay_transactions()
    object_config = None
    # Get objects read OID.
    read_oid = object_id.read_oid
    #object_type = object_id.object_type

    if decrypt and not config.master_key:
        if config.uuid:
            log_msg = _("Missing AES master key. Unable to decrypt config data.", log=True)[1]
            logger.warning(log_msg)
        return

    # If we got no object_config from cache try to read from backend.
    if config.debug_level("backend_reads") > 0:
        data_type = "data"
        if checksum_only:
            data_type = "checksum"
        log_msg = _("Reading object ({data_type}) from backend: {read_oid}", log=True)[1]
        log_msg = log_msg.format(data_type=data_type, read_oid=read_oid)
        logger.debug(log_msg)

    if checksum_only:
        # Read only objects checksum from backend if it does not exists in
        # checksum cache.
        try:
            object_config = read(object_id, parameters=['CHECKSUM','SYNC_CHECKSUM'])
        except Exception as e:
            config.raise_exception()
            log_msg = _("Failed to read config (checksum) from backend: {object_id}: {e}", log=True)[1]
            log_msg = log_msg.format(object_id=object_id, e=e)
            logger.critical(log_msg, exc_info=True)
            return
        return object_config

    # Read object config from backend. The read() function from backend
    # must return None if object does not exist.
    try:
        object_config = read(object_id, parameters=parameters)
    except Exception as e:
        log_msg = _("Failed to read config from backend: {object_id}: {e}", log=True)[1]
        log_msg = log_msg.format(object_id=object_id, e=e)
        logger.critical(log_msg, exc_info=True)
        return

    if not object_config:
        return

    # Decrypt object config.
    if decrypt:
        object_config = ObjectConfig(object_id, object_config)
        object_config.decrypt(config.master_key)

    return object_config

def check_maintenance(object_id, cluster):
    """ Refuse a change to an object of the tree while the site is in maintenance.

    Only a change that starts here: that is what <cluster> says, it
    hands the change on to the other nodes. What the cluster and the
    sync bring in is written with cluster=False, and a replication
    that hands on with cluster=True says so with
    maintenance.override(). Raised, not returned: a caller that
    ignores the result would commit the rest of its transaction.
    """
    if not cluster:
        return
    if object_id.object_type not in config.tree_object_types:
        return
    if not maintenance.is_active():
        return
    msg = _("Site is in maintenance, objects are not written (see: otpme-site maintenance {site}): {oid}")
    msg = msg.format(site=config.site, oid=object_id)
    raise MaintenanceMode(msg)

@match_typing
@handle_daemon_shutdown()
#@oid_lock(args_oid_pos=[0], write=True)
def write_config(
    object_id: oid.OTPmeOid,
    instance: object=None,
    object_config: Union[dict,None]=None,
    cluster: bool=False,
    wait_for_cluster_writes: bool=False,
    full_index_update: bool=False,
    full_data_update: bool=False,
    full_ldif_update: bool=False,
    full_acl_update: bool=False,
    index_journal: Union[List,None]=None,
    ldif_journal: Union[List,None]=None,
    acl_journal: Union[List,None]=None,
    use_index_journal: bool=False,
    use_ldif_journal: bool=False,
    use_acl_journal: bool=False,
    no_transaction: bool=False,
    encrypt: bool=True,
    **kwargs
    ):
    """ Write object config to backend and update config cache. """
    # Get logger.
    if index_journal is None:
        index_journal = []
    if ldif_journal is None:
        ldif_journal = []
    if acl_journal is None:
        acl_journal = []
    logger = config.logger
    if not config.master_key:
        msg, log_msg = _("Missing AES master key. Unable to encrypt config data.", log=True)
        logger.critical(log_msg)
        raise OTPmeException(msg)
    if full_index_update and index_journal:
        msg = _("You can use only one of <full_index_update> or <index_journal>.")
        raise OTPmeException(msg)
    if full_acl_update and acl_journal:
        msg = _("You can use only one of <full_acl_update> or <acl_journal>.")
        raise OTPmeException(msg)
    if full_ldif_update and ldif_journal:
        msg = _("You can use only one of <full_ldif_update> or <ldif_journal>.")
        raise OTPmeException(msg)

    check_maintenance(object_id, cluster)

    # Replay any leftover transaction.
    replay_before_change(object_id)

    # Get config from instance.
    if instance is not None:
        object_config = instance.object_config
    else:
        object_config = ObjectConfig(object_id, object_config, encrypted=False)

    # Encrypt object config and update checksums.
    if encrypt:
        object_config = object_config.encrypt(config.master_key)
    else:
        object_config = object_config.copy()

    # Write config file.
    write_status = write(object_id=object_id,
                    object_config=object_config,
                    acl_journal=acl_journal,
                    ldif_journal=ldif_journal,
                    index_journal=index_journal,
                    full_index_update=full_index_update,
                    full_data_update=full_data_update,
                    full_ldif_update=full_ldif_update,
                    full_acl_update=full_acl_update,
                    use_index_journal=use_index_journal,
                    use_ldif_journal=use_ldif_journal,
                    use_acl_journal=use_acl_journal,
                    no_transaction=no_transaction,
                    wait_for_cluster_writes=wait_for_cluster_writes,
                    cluster=cluster,
                    **kwargs)
    # Update config cache.
    if write_status:
        # With an active transaction the object gets outdated
        # on successful commit.
        _transaction = get_transaction()
        if _transaction is None:
            # Make sure object is outdated in caches.
            outdate_object(object_id, cache_type="all")

    return write_status

@match_typing
@handle_daemon_shutdown()
#@oid_lock(args_oid_pos=[0, 1], write=True)
def rename_object(
    object_id: oid.OTPmeOid,
    new_object_id: oid.OTPmeOid,
    no_transaction: bool=False,
    cluster: bool=False
    ):
    """ Rename object. """
    check_maintenance(object_id, cluster)
    # Replay any leftover transaction.
    replay_before_change(object_id, new_object_id)
    # Rename object in backend.
    rename(object_id,
            new_object_id,
            no_transaction=no_transaction,
            cluster=cluster)
    # Outdate object.
    outdate_object(object_id, cache_type="all")
    return True

@match_typing
@handle_daemon_shutdown()
#@oid_lock(args_oid_pos=[0], write=True)
def delete_object(
    object_id: oid.OTPmeOid,
    no_transaction: bool=False,
    no_exists_check: bool=False,
    cluster: bool=False,
    wait_for_cluster_writes: bool=False,
    update_nsscache: bool=True,
    ):
    """ Delete object. """
    check_maintenance(object_id, cluster)
    # Replay any leftover transaction.
    replay_before_change(object_id)
    # Get objects UUID before deleting from backend.
    object_uuid = get_uuid(object_id)
    if object_uuid == config.realm_uuid:
        raise Exception(_("Cannot delete own realm."))
    if object_uuid == config.site_uuid:
        raise Exception(_("Cannot delete own site."))
    # Remove object from backend.
    delete(object_id=object_id,
        no_transaction=no_transaction,
        no_exists_check=no_exists_check,
        update_nsscache=update_nsscache,
        wait_for_cluster_writes=wait_for_cluster_writes,
        cluster=cluster)
    # Outdate object.
    outdate_object(object_id, cache_type="all")
    # Every node takes a deleted site out here, also the ones clusterd
    # tells: its pinned cert goes with it.
    if object_id.object_type == "site":
        from otpme.lib import host
        host.remove_site_cert(realm=object_id.realm, site=object_id.name)
    return True

@match_typing
def outdate_object(object_id: oid.OTPmeOid, cache_type: Union[str,None]=None):
    """ Outdate object in caches, sync list etc. """
    object_site = object_id.site
    object_realm = object_id.realm
    object_type = object_id.object_type
    object_uuid = get_uuid(object_id)

    # Clear OID from cache. No cache type and "all" both clear the
    # instance of this object in this process; a cache type clears
    # only that cache (see cache.clear()).
    cache.clear(object_id, cache_type=cache_type)
    # Clear ACL decode cache.
    decode_acl_cache.invalidate()
    # Clear search caches: the one of the group of this object type
    # (tree, data or session) and "default". That one holds the searches
    # without <object_type> and the ones with <object_types> (e.g. of
    # ldapd), and an object of any type may be in their result.
    search_cache.invalidate(object_type=object_type)
    search_cache.invalidate("default")
    index_search_cache.invalidate(object_type=object_type)
    index_search_cache.invalidate("default")
    if object_type in config.tree_object_types:
        # Clear ldif cache.
        ldif_cache.invalidate()
        # Clear LDAP cache.
        ldap_search_cache.invalidate()
    elif object_type == "photo":
        # The LDIF a user shows includes its photo, see
        # OTPmeObject.get_ldif().
        ldif_cache.invalidate()

    if object_type == "realm" or object_type == "site":
        # Clear sync map for all sites.
        outdate_sync_map()
    elif object_realm and object_site:
        # Clear sync map for objects realm/site.
        outdate_sync_map(realm=object_realm,
                        site=object_site,
                        object_types=[object_type])
    # Clear ACL cache.
    if object_type == "role" or object_type == "aclgroup":
        # A role decides for the tokens in it, and for the roles in it,
        # on whatever object it holds an ACL on. The ACL cache keeps the
        # answers by object and token, so a token taken out of a role,
        # or a role disabled or deleted, kept what it was granted until
        # each object was written again. Clear all of it: roles are
        # written by admins, not on a login. Here and not in the methods
        # that change a role, so a change that comes by sync clears it
        # too, and only once it is written.
        # An ACL group the same: what it holds is granted on every
        # object it is on.
        cache.outdate_acl_cache()
    elif object_uuid:
        cache.outdate_acl_cache(object_uuid=object_uuid)

    # Make sure we notify ldapd about changed objects (e.g. clear ldap search cache).
    if config.daemon_mode:
        if config.get_ldap_settings(object_type):
            outdate_ldap_object(object_id)
        # A photo is handed out as the jpegPhoto of its user (see
        # data_objects/photo.py), so it is the user's entry that is
        # outdated.
        elif object_type == "photo":
            user_oid = get_oid(object_id.user_uuid,
                                object_type="user",
                                instance=True)
            if user_oid:
                outdate_ldap_object(user_oid)
        # What an ACL group grants decides what is in the entries of the
        # objects it is on, see ldap.server.sync_outdated_objects().
        elif object_type == "aclgroup":
            outdate_ldap_object(object_id)

def outdate_ldap_object(object_id: oid.OTPmeOid):
    """ Tell ldapd to drop this object from its caches.

    Those caches hold the rendered LDIF of every object it handed out,
    so they are big and expensive to build. Naming the object that
    changed keeps all the other ones alive: telling ldapd to clear
    everything makes it run cold again, which costs about twice the CPU
    per request until it is warm.

    We must not take the entries out after handing them over. With more
    than one ldapd process the first one to look would take them away
    from all the others, which is why a shared flag does not work here.
    """
    read_oid = object_id.read_oid
    # The shared search results are keyed by the search, not by object,
    # so there is no telling which of them the changed object belongs
    # to. Unlike the caches inside a process this one is shared, so
    # clearing it here reaches every ldapd at once.
    try:
        multiprocessing.ldap_shared_queries.clear()
    except Exception as e:
        log_msg = _("Failed to clear shared LDAP queries: {error}", log=True)[1]
        log_msg = log_msg.format(error=e)
        config.logger.warning(log_msg)
    # A resolved DN points at the directory an object lives in, so a
    # renamed or deleted one has to take its entry with it.
    outdate_ldap_lookup(object_id)
    try:
        outdated_objects = multiprocessing.ldap_outdated_objects
        # The object first, the counter last: whoever sees the new
        # counter has to find the object in the dict already. Keyed by
        # the hash of the OID, not the OID itself: memcached refuses a
        # key over 250 bytes or one with a space in it, and an object
        # name may well have one. The OID goes into the value, our
        # readers need it to find what to drop.
        outdated_objects[stuff.gen_sha256(read_oid)] = {
                                            'oid'   : read_oid,
                                            'time'  : time.monotonic(),
                                            }
        try:
            counter = outdated_objects[LDAP_OUTDATED_COUNTER_KEY]
        except KeyError:
            counter = 0
        counter += 1
        if counter % LDAP_OUTDATED_PRUNE_EVERY == 0:
            prune_ldap_outdated_objects(outdated_objects)
        outdated_objects[LDAP_OUTDATED_COUNTER_KEY] = counter
    except Exception as e:
        # Nothing to fall back to, and nothing catches this later: the
        # caches of ldapd have no age of their own, this is the only
        # thing that tells them an object changed. So whatever is in
        # them for this object stays until the process restarts, which
        # is why this is critical and not a warning.
        log_msg = _("Failed to outdate LDAP object: {oid}: {error}", log=True)[1]
        log_msg = log_msg.format(oid=read_oid, error=e)
        config.logger.critical(log_msg)

def get_ldap_lookup_key(object_dn):
    """ Get the key a resolved DN is stored under.

    Hashed: a DN comes from the client, so there is no telling how long
    it is or what it has in it, and memcached refuses keys over 250
    bytes. ldapd builds the same key, see get_shared_lookup_key().
    """
    return stuff.gen_sha256(object_dn)

def outdate_ldap_lookup(object_id: oid.OTPmeOid):
    """ Drop what ldapd knows about the DN of this object.

    ldapd caches by the DN without the client part (see
    split_client_dn()), so one key covers the object no matter which
    client asked for it.
    """
    try:
        shared_lookups = multiprocessing.ldap_shared_lookups
    except Exception as e:
        log_msg = _("Failed to get shared LDAP lookups: {error}", log=True)[1]
        log_msg = log_msg.format(error=e)
        config.logger.warning(log_msg)
        return
    try:
        object_dn = object_id.dn
    except Exception:
        object_dn = None
    if not object_dn:
        # realm, site and unit have no DN attribute mapped to anything,
        # so we cannot name their entry. They hardly ever change, so
        # taking the whole thing is good enough.
        try:
            shared_lookups.clear()
        except Exception as e:
            log_msg = _("Failed to clear shared LDAP lookups: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            config.logger.warning(log_msg)
        return
    try:
        shared_lookups.pop(get_ldap_lookup_key(object_dn))
    except KeyError:
        pass
    except Exception as e:
        log_msg = _("Failed to drop shared LDAP lookup: {oid}: {error}", log=True)[1]
        log_msg = log_msg.format(oid=object_id.read_oid, error=e)
        config.logger.warning(log_msg)

def prune_ldap_outdated_objects(outdated_objects):
    """ Remove the entries no reader can need anymore.

    Readers that fell behind further than what we remove here cannot
    know what they missed, so we tell them how far we cleaned up and
    they throw away everything.
    """
    min_time = time.monotonic() - LDAP_OUTDATED_MAX_AGE
    pruned = None
    for x_key, x_value in outdated_objects.dict().items():
        if x_key == LDAP_OUTDATED_COUNTER_KEY:
            continue
        if x_key == LDAP_OUTDATED_PRUNED_KEY:
            continue
        try:
            x_time = x_value['time']
        except (TypeError, KeyError):
            continue
        if x_time is None or x_time >= min_time:
            continue
        try:
            outdated_objects.pop(x_key)
        except KeyError:
            continue
        if pruned is None or x_time > pruned:
            pruned = x_time
    if pruned is None:
        return
    try:
        old_pruned = outdated_objects[LDAP_OUTDATED_PRUNED_KEY]
    except KeyError:
        old_pruned = None
    if old_pruned is not None and old_pruned >= pruned:
        return
    outdated_objects[LDAP_OUTDATED_PRUNED_KEY] = pruned

def get_ldap_outdated_counter():
    """ Get the number of objects that were outdated so far.

    One key, so this is a single roundtrip. ldapd asks for it once per
    request and only reads the objects when the number changed.
    """
    try:
        return multiprocessing.ldap_outdated_objects[LDAP_OUTDATED_COUNTER_KEY]
    except KeyError:
        return 0
    except Exception:
        return None

def get_ldap_outdated_objects():
    """ Get the outdated objects and how far the dict was cleaned up.

    Returns them by OID: the dict is keyed by its hash, so the OID
    itself comes out of the value, see outdate_ldap_object().
    """
    shared_objects = multiprocessing.ldap_outdated_objects.dict()
    shared_objects.pop(LDAP_OUTDATED_COUNTER_KEY, None)
    pruned = shared_objects.pop(LDAP_OUTDATED_PRUNED_KEY, None)
    outdated_objects = {}
    for x_value in shared_objects.values():
        try:
            outdated_objects[x_value['oid']] = x_value['time']
        except (TypeError, KeyError):
            continue
    return outdated_objects, pruned

@match_typing
def import_config(
    object_config: dict,
    object_id: Union[oid.OTPmeOid,None]=None,
    force: bool=False,
    aes_key: Union[str,None]=None,
    callback: JobCallback=default_callback,
    **kwargs
    ):
    """ Import object config. """
    if not object_id:
        # Try to get object ID.
        try:
            object_id = object_config['OID']
        except Exception:
            object_id = None

    if not object_id:
        return callback.error(_("Missing OID. Import failed."))

    # Detect duplicate UUIDs
    try:
        object_uuid = object_config['UUID']
    except Exception:
        object_uuid = None

    if object_uuid:
        x = get_object(uuid=object_uuid)
        if x and x.oid != object_id:
            msg = _("UUID conflict: {object_id} <> {x_oid}")
            msg = msg.format(object_id=object_id, x_oid=x.oid)
            return callback.error(msg)

    # Get OID.
    if not object_id or not isinstance(object_id, oid.OTPmeOid):
        object_id = oid.get(object_id=object_id)

    # Decrypt object config. Before anything is asked or touched: the
    # object that is there was deleted first, and a wrong password or a
    # write that failed left nothing at all.
    object_config = ObjectConfig(object_id, object_config)
    try:
        object_config.decrypt(aes_key)
    except Exception as e:
        msg = _("Failed to decrypt object config: {error}")
        msg = msg.format(error=e)
        return callback.error(msg)
    # Remove OID from object config before import.
    object_config.pop("OID")

    exists = object_exists(object_id)
    if exists and not force:
        msg = _("Object '{object_id}' already exists. Override?: ")
        msg = msg.format(object_id=object_id)
        answer = callback.ask(msg)
        if answer.lower() != "y":
            return callback.abort()

    # Write object config to backend. An object that is there is written
    # over whole -- its data, index, ACLs and LDIF -- the way the sync
    # writes an object it got, and not deleted first.
    try:
        write_config(object_id=object_id,
                    object_config=object_config,
                    cluster=True,
                    full_data_update=exists,
                    full_index_update=exists,
                    full_acl_update=exists,
                    full_ldif_update=exists)
    except Exception:
        config.raise_exception()
        return callback.error(_("Error writing object config."))

    msg = _("Imported: {object_id}")
    msg = msg.format(object_id=object_id)
    return callback.ok(msg)

@match_typing
def get_checksum(object_id: oid.OTPmeOid):
    """ Get object checksum. """
    checksum = None
    read_oid = object_id.read_oid
    object_type = object_id.object_type
    # Try to get checksum from index.
    checksum = fast_index_lookup("read_oid", read_oid, "checksum", object_type)
    if not checksum:
        result = search(attribute="read_oid",
                        value=read_oid,
                        object_type=object_type,
                        return_type="checksum")
        if result:
            checksum = result[0]

    if not checksum:
        # Try to get checksum from object config.
        object_config = read_config(object_id=object_id, checksum_only=True)
        if object_config:
            checksum = object_config['CHECKSUM']

    return checksum

@match_typing
def get_sync_checksum(object_id: oid.OTPmeOid):
    """ Get object sync checksum. """
    sync_checksum = None
    read_oid = object_id.read_oid
    object_type = object_id.object_type
    # Try to get sync checksum from index.
    result = search(attribute="read_oid",
                    value=read_oid,
                    object_type=object_type,
                    return_type="sync_checksum")
    if result:
        sync_checksum = result[0]

    if not sync_checksum:
        # Try to get sync checksum from object config.
        object_config = read_config(object_id=object_id, checksum_only=True)
        if object_config:
            sync_checksum = object_config['SYNC_CHECKSUM']

    return sync_checksum

def dump_sync_map():
    """ Dump sync map. """
    data = multiprocessing.sync_map.copy()
    dump_data = pprint.pformat(data)
    return dump_data

@match_typing
def get_sync_map_lock(sync_map_id: str, timeout: Union[int,None]=None):
    """ Acquire sync map lock. """
    lock_id = f"sync_map:{sync_map_id}"
    lock = locking.acquire_lock(lock_type=SYNC_MAP_LOCK_TYPE,
                                lock_id=lock_id,
                                timeout=timeout)
    return lock

@match_typing
def add_sync_map(
    realm: str,
    site: str,
    peer_realm: str,
    peer_site: str,
    checksum: str,
    object_types: List
    ):
    """ Add sync list checksum to sync map. """
    sync_map_id = (f"site:{peer_realm}/{peer_site}")
    # Acquire sync map lock.
    sync_map_lock = get_sync_map_lock(sync_map_id)
    try:
        # Get site/node entry from sync map.
        try:
            map_entry = multiprocessing.sync_map[sync_map_id]
            map_entry = map_entry.copy()
        except Exception:
            map_entry = {}

        if realm not in map_entry:
            map_entry[realm] = {}

        # Update map entry.
        map_entry[realm][site] = {
                                    'time'          : time.time(),
                                    'checksum'      : checksum,
                                    'object_types'  : object_types,
                                }
        # Update sync map entry.
        multiprocessing.sync_map[sync_map_id] = map_entry
    finally:
        sync_map_lock.release_lock()

@match_typing
def get_sync_map(
    realm: str,
    site: str,
    peer_realm: str,
    peer_site: str,
    timeout: Union[int,None]=None
    ):
    """ Get sync list checksum from sync map. """
    sync_map_id = (f"site:{peer_realm}/{peer_site}")
    # Acquire sync lock.
    sync_map_lock = get_sync_map_lock(sync_map_id, timeout=timeout)
    try:
        # Remove outdated sync maps from cache.
        clear_outdated_sync_maps()

        # Get site/node entry from sync map.
        try:
            map_entry = multiprocessing.sync_map[sync_map_id].copy()
        except Exception:
            map_entry = {}
        # Get sync list checksum.
        try:
            sync_list_checksum = map_entry[realm][site]['checksum']
        except Exception:
            sync_list_checksum = None
    finally:
        sync_map_lock.release_lock()

    return sync_list_checksum

@match_typing
def outdate_sync_map(
    realm: Union[str,None]=None,
    site: Union[str,None]=None,
    object_types: Union[List,None]=None
    ):
    """ Make sure sync maps that include one of object_types are cleared. """
    if site:
        if not realm:
            raise Exception(_("Need <realm> when <site> is given."))
        sites_list = search(realm=realm,
                            object_type="site",
                            attribute="name",
                            value=site,
                            return_type="oid")
    else:
        sites_list = search(realm=realm,
                            object_type="site",
                            attribute="uuid",
                            value="*",
                            return_type="oid")
    for x in sites_list:
        multiprocessing.add_to_clear_queue(
                                multiprocessing.sync_map_cache_clear_queue,
                                [x.realm, x.site, object_types])

def clear_outdated_sync_maps():
    """ Remove outdated sync maps from cache. """
    lock_id = "clear_outdated_sync_maps"
    lock = locking.acquire_lock(lock_type=SYNC_MAP_LOCK_TYPE, lock_id=lock_id)
    try:
        queue = multiprocessing.sync_map_cache_clear_queue
        for x in multiprocessing.drain_clear_queue(queue):
            x_realm = x[0]
            x_site = x[1]
            x_object_types = x[2]
            clear_sync_map(realm=x_realm, site=x_site, object_types=x_object_types)
    finally:
        lock.release_lock()

@match_typing
def clear_sync_map(realm: str, site: str, object_types: Union[List,None]=None):
    """ Clear given realm/site from sync map. """
    for x in list(multiprocessing.sync_map.copy()):
        for x_realm in list(multiprocessing.sync_map[x].copy()):
            if realm and x_realm:
                if x_realm != realm:
                    continue
            for x_site in list(multiprocessing.sync_map[x][x_realm].copy()):
                if site and x_site:
                    if x_site != site:
                        continue

                clear_map = False
                if object_types:
                    for object_type in object_types:
                        map_entry = multiprocessing.sync_map[x].copy()
                        x_object_types = map_entry[x_realm][x_site]['object_types'].copy()
                        if not x_object_types:
                            continue
                        if object_type in x_object_types:
                            clear_map = True
                            break
                else:
                    clear_map = True

                if clear_map:
                    # Get site/node entry from sync map.
                    try:
                        map_entry = multiprocessing.sync_map[x]
                        map_entry[x_realm].pop(x_site)
                    except Exception:
                        map_entry = {}
                    # Update entry.
                    multiprocessing.sync_map[x] = map_entry

@match_typing
def get_list_checksum(object_data, checksum_attribute):
    """ The checksum of one object for a sync list.

    A base attribute of the index (sync_checksum) comes back as a value,
    a registered one (sync_checksum:<view>) as a list of them. An object
    that has none yet answers with nothing, and the peer will ask for it.
    """
    try:
        checksum = object_data[checksum_attribute]
    except KeyError:
        return None
    if isinstance(checksum, list):
        if not checksum:
            return None
        return checksum[0]
    return checksum

def get_sync_list(
    realm: str,
    site: str,
    object_types: Union[List,None]=None,
    skip_users: List=None,
    skip_admin: bool=False,
    skip_list: List=None,
    include_uuids: dict=None,
    checksum_only_types: Union[List,None]=None,
    include_templates: bool=False,
    peer: object=None,
    quiet: bool=False
    ):
    """ Get sync list.

    With a <peer> this is the serving side: every object is listed with
    the checksum of the view that peer gets, so a field the peer never
    receives does not make it ask for the object again.

    Without one this is the asking side, comparing what it holds. What
    it holds is SYNC_CHECKSUM, which is the checksum of its own view --
    the serving side put it there when it handed the object over (see
    OTPmeObject.get_sync_config()).
    """
    sync_list = {}
    # Get logger.
    logger = config.logger

    # The view is resolved per object type. It used to be resolved once
    # for the whole site, and for most peers that is still the same
    # answer for every type -- but a node of a site we trust is given
    # our users and their tokens whole and everything else reduced, so
    # one answer for all of them would list an object under a checksum
    # it was never handed, and the peer would ask for it again on every
    # run, for good.
    #
    # The full view is the whole object, so what it is listed with is
    # the checksum of the whole object -- sync_checksum, which the index
    # keeps for every object anyway. Only the reduced views have a
    # checksum of their own.
    peer_site_uuid = None
    if peer is not None:
        site_oid = oid.get(object_type="site", realm=realm, name=site)
        peer_site_uuid = get_uuid(site_oid)

    def get_checksum_attribute(object_type):
        """ The index column holding the checksum of the peers view. """
        if peer is None:
            return "sync_checksum"
        from otpme.lib.classes.otpme_object import get_sync_audience
        audience = get_sync_audience(peer=peer,
                                    object_site_uuid=peer_site_uuid,
                                    object_type=object_type)
        if audience == "full":
            return "sync_checksum"
        return f"sync_checksum:{audience}"

    if not object_types:
        # FIXME: get objects from config.tree_object_types and flat_object_types?
        object_types = [
                        "realm",
                        "site",
                        "user",
                        "token",
                        "group",
                        "accessgroup",
                        "client",
                        "node",
                        "host",
                        "unit",
                        "role",
                        "policy",
                        "resolver",
                        "script",
                        "dictionary",
                        "ca",
                        "pool",
                        "share",
                        "used_otp",
                        "used_sotp",
                        "failed_pass",
                        "token_counter",
                        "revoked_signature",
                        ]

    if skip_users is None:
        skip_users = []
        _skip_users = []
    else:
        _skip_users = list(skip_users)

    if skip_list is None:
        skip_list = []
        _skip_list = []
    else:
        _skip_list = list(skip_list)

    # Add admin + tokens to skip list if requested.
    if skip_admin:
        _skip_users.append(config.admin_user_name)
        result = search(object_type="group",
                        attribute="name",
                        value=config.admin_group,
                        realm=config.realm,
                        site=config.site,
                        return_type="full_oid")
        if result:
            admin_group_oid = result[0]
            _skip_list.append(admin_group_oid)

    # Add "skip users" token to skip list.
    for user_name in _skip_users:
        result = search(object_type="user",
                        return_type="full_oid",
                        attribute="name",
                        value=user_name,
                        realm=realm,
                        site=site)
        if not result:
            continue
        user_oid = result[0]
        if user_oid not in _skip_list:
            _skip_list.append(user_oid)
        if "token" in object_types:
            search_regex = f"{user_name}/*"
            user_tokens = search(object_type="token",
                                attribute="rel_path",
                                value=search_regex,
                                return_type="full_oid",
                                realm=realm,
                                site=site)
            _skip_list += user_tokens

    # Passwords stay on the nodes of the site that owns them: a host gets
    # none, and neither does a node of another site or realm. Not the
    # passwords and not anything below their unit. A password that was
    # moved out of it is still a password.
    skip_passwords = False
    if peer is not None:
        if peer.type == "host":
            skip_passwords = True
        elif peer.realm != config.realm or peer.site != config.site:
            skip_passwords = True
    # Asked only where it is needed: the asking side, a host among them,
    # does not always have the password module registered.
    pass_unit_path = None
    if skip_passwords:
        pass_unit = config.get_default_unit("pass")
        pass_unit_path = f"/{realm}/{site}/{pass_unit}"

    def is_skipped_password(object_type, object_data):
        """ If <object_data> is not for the peer, see above. """
        if not skip_passwords:
            return False
        if object_type == "pass":
            return True
        object_path = object_data['path']
        if object_path == pass_unit_path:
            return True
        return object_path.startswith(f"{pass_unit_path}/")

    if not quiet:
        log_msg = _("Generating sync list...", log=True)[1]
        logger.debug(log_msg)

    for t in config.object_types:
        if not t in object_types:
            continue
        if skip_passwords and t == "pass":
            continue
        # By default we do not include templates.
        search_attrs = {
                        'uuid'      : {
                                    'value'     : '*',
                                    },
                        'template'  : {
                                    'value'     : False,
                                    },
                        }
        if include_templates:
            try:
                search_attrs.pop('template')
            except KeyError:
                pass
        if t not in config.tree_object_types:
            try:
                search_attrs.pop('template')
            except KeyError:
                pass

        checksum_attribute = get_checksum_attribute(t)
        # Get object checksums from index.
        object_checksums = search(object_type=t,
                                #attribute="uuid",
                                #value="*",
                                attributes=search_attrs,
                                realm=realm,
                                site=site,
                                return_attributes=['full_oid',
                                                    'path',
                                                    checksum_attribute])
        # Add checksums to sync list.
        for x in object_checksums:
            x_data = object_checksums[x]
            x_oid = x_data['full_oid']
            if is_skipped_password(t, x_data):
                continue
            x_checksum = get_list_checksum(x_data, checksum_attribute)
            if x_oid in _skip_list:
                continue
            sync_list[x_oid] = x_checksum

    if include_uuids is not None:
        # By default we do not include templates.
        x_search_attrs = {
                        'template'  : {
                                    'value'     : include_templates,
                                    },
                        }

        for t in include_uuids:
            uuids = include_uuids[t]
            x_search_attrs['uuid'] = {}
            x_search_attrs['uuid']['values'] = uuids
            checksum_attribute = get_checksum_attribute(t)
            # Get object checksums from index.
            object_checksums = search(object_type=t,
                                    #attribute="uuid",
                                    #values=uuids,
                                    attributes=x_search_attrs,
                                    realm=realm,
                                    site=site,
                                    return_attributes=['full_oid',
                                                        'path',
                                                        checksum_attribute])
            # Add checksums to sync list.
            for x in object_checksums:
                x_data = object_checksums[x]
                x_oid = x_data['full_oid']
                if is_skipped_password(t, x_data):
                    continue
                x_checksum = get_list_checksum(x_data, checksum_attribute)
                if x_oid in _skip_list:
                    continue
                sync_list[x_oid] = x_checksum

    # One type at a time, like the loop above, because the column the
    # checksum is read from is the one of that type's view. The search
    # attributes are built here as well: taking the ones the loop above
    # happened to leave behind means taking whatever its last type
    # needed, and with no type before it, nothing at all.
    for t in (checksum_only_types or []):
        c_search_attrs = {
                        'uuid'      : {
                                    'value'     : '*',
                                    },
                        'template'  : {
                                    'value'     : False,
                                    },
                        }
        if include_templates or t not in config.tree_object_types:
            c_search_attrs.pop('template')
        checksum_attribute = get_checksum_attribute(t)
        # Get object checksums from index.
        object_checksums = search(object_type=t,
                                #attribute="uuid",
                                #value="*",
                                attributes=c_search_attrs,
                                realm=realm,
                                site=site,
                                return_attributes=['full_oid',
                                                    'path',
                                                    checksum_attribute])
        # Add checksums to sync list.
        for x in object_checksums:
            x_data = object_checksums[x]
            x_oid = x_data['full_oid']
            if is_skipped_password(t, x_data):
                continue
            x_checksum = get_list_checksum(x_data, checksum_attribute)
            if x_oid in _skip_list:
                continue
            sync_list[x_oid] = x_checksum

    # A host gets more about itself than about any other host, so its own
    # object is the one entry of the list that is not of the view the
    # rest is (see otpme_object.get_sync_audience()). Without this the
    # host would compare the wrong checksum against its own object and
    # download it again on every single sync.
    #
    # full_oid is asked for although the OID could be worked out: a
    # search for a single attribute answers with a plain list instead of
    # one entry per object, and then there would be nothing to read the
    # checksum from.
    if peer is not None and peer.type == "host":
        from otpme.lib.classes.otpme_object import peer_is_sso_host
        self_audience = "host:self"
        if peer_is_sso_host(peer):
            self_audience = f"{self_audience}:sso"
        self_attribute = f"sync_checksum:{self_audience}"
        own_data = search(object_type=peer.type,
                        attribute="uuid",
                        value=peer.uuid,
                        return_attributes=['full_oid', self_attribute])
        try:
            own_entry = own_data[peer.uuid]
        except KeyError:
            own_entry = None
        if own_entry:
            own_oid = own_entry['full_oid']
            if own_oid in sync_list:
                sync_list[own_oid] = get_list_checksum(own_entry,
                                                    self_attribute)

    # NOTE: Its important to use the same JSON module on each host
    #       so we do not use otpme.lib.json.
    # Gen sync list checksum.
    sync_list_checksum = json.dumps(sync_list, sort_keys=True)
    sync_list_checksum = stuff.gen_md5(sync_list_checksum)

    return sync_list, sync_list_checksum

@match_typing
def get_instance_from_oid(
    object_id: oid.OTPmeOid,
    object_config: Union[dict,ObjectConfig,None]=None,
    load: bool=True
    ):
    """ Load instance from oid.

    With <load> False the instance is built but not filled: the class is
    resolved and its __init__ has run, and nothing has been read,
    decrypted or turned into variables. That is enough for whoever only
    needs to know what kind of object this is -- which fields of it go
    to which peer, for one (see OTPmeObject.get_sync_config()).
    """
    # Get logger.
    logger = config.logger
    # Get object type.
    object_type = object_id.object_type
    # Get object class stuff.
    class_getter, getter_args = get_class_getter(object_type)
    # Try to get class getter arguments from object config.
    args = {}
    if getter_args:
        _object_config = None
        if object_config:
            _object_config = object_config.copy()
        if not _object_config:
            _object_config = read_config(object_id)
        if not _object_config:
            return
        for conf_arg in getter_args:
            getter_arg = getter_args[conf_arg]
            try:
                val = _object_config[conf_arg]
            except Exception:
                log_msg = _("Missing object config parameter: {object_id}: {conf_arg}", log=True)[1]
                log_msg = log_msg.format(object_id=object_id, conf_arg=conf_arg)
                logger.critical(log_msg)
                return
            args[getter_arg] = val

    # Try to get object class.
    try:
        object_class = class_getter(**args)
    except Exception as e:
        msg = _("Error creating {object_type} class '{object_id}': {e}")
        msg = msg.format(object_type=object_type, object_id=object_id, e=e)
        config.raise_exception()
        raise OTPmeException(msg) from e

    # Try to load class.
    try:
        instance = object_class(object_id=object_id,
                        object_config=object_config)
    except Exception as e:
        msg, log_msg = _("Failed to load object class: {object_id}: {e}", log=True)
        msg = msg.format(object_id=object_id, e=e)
        log_msg = log_msg.format(object_id=object_id, e=e)
        logger.critical(log_msg, exc_info=True)
        config.raise_exception()
        raise OTPmeException(msg) from e

    if not load:
        # Unloaded, but not anonymous. The realm, the site and the unit
        # are written to the config as UUIDs, so who this object is and
        # where it sits costs four assignments instead of reading and
        # decrypting the whole thing. With them the instance answers
        # get_sync_config() and get_parent_uuid() as any other would.
        identity_attributes = {
                            'UUID'  : "uuid",
                            'REALM' : "realm_uuid",
                            'SITE'  : "site_uuid",
                            'UNIT'  : "unit_uuid",
                            }
        # The parent of a token is its owner. Without this it is the
        # user found by the name in the path of the token, which is
        # not unique beyond a site.
        if object_type == "token":
            identity_attributes['OWNER'] = "owner_uuid"
        for config_attribute in identity_attributes:
            try:
                value = object_config[config_attribute]
            except KeyError:
                continue
            setattr(instance, identity_attributes[config_attribute], value)
        return instance

    # Try to load instance.
    try:
        instance._load()
    except Exception as e:
        msg, log_msg = _("Failed to load object from OID: {object_id}: {e}", log=True)
        msg = msg.format(object_id=object_id, e=e)
        log_msg = log_msg.format(object_id=object_id, e=e)
        logger.critical(log_msg)
        config.raise_exception()
        raise OTPmeException(msg) from e

    return instance

@match_typing
def get_object(
    object_id: Union[oid.OTPmeOid,None]=None,
    uuid: Union[str,None]=None,
    object_type: Union[str,None]=None,
    path: Union[str,None]=None,
    rel_path: Union[str,None]=None,
    realm: Union[str,None]=None,
    site: Union[str,None]=None,
    unit: Union[str,None]=None,
    name: Union[str,None]=None,
    run_policies: bool=False,
    log_exists: bool=True,
    use_cache: bool=True,
    add_to_cache: bool=True,
    **kwargs
    ):
    """ Get object from backend.

    <use_cache> is about reading, <add_to_cache> about writing. A caller
    that walks every object once -- a sync, for one -- gets nothing back
    from the cache and leaves an instance of every object it touched in
    it, which for a site of any size is what fills the memory.
    """
    instance = None
    # Get logger.
    logger = config.logger

    if use_cache:
        try:
            instance = get_object_from_cache(object_id=object_id,
                                            uuid=uuid,
                                            object_type=object_type,
                                            path=path,
                                            rel_path=rel_path,
                                            realm=realm,
                                            site=site,
                                            unit=unit,
                                            name=name,
                                            run_policies=run_policies,
                                            **kwargs)
        except Exception as e:
            #config.raise_exception()
            msg = _("Failed to get object from cache: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        if instance:
            return instance

    # Try to get full OID via UUID.
    if uuid and not object_id:
        object_id = get_oid(uuid=uuid,
                            realm=realm,
                            site=site,
                            object_type=object_type,
                            instance=True)
        if not object_id:
            return

    if not object_id or not object_id.full_oid:
        _read_oid = None
        # Get attributes from read OID.
        if object_id:
            name = object_id.name
            realm = object_id.realm
            if object_id.site:
                site = object_id.site
            _read_oid = object_id.read_oid
            object_type = object_id.object_type
        # Try to get full OID via attributes.
        try:
            object_id = oid.get(object_id=_read_oid,
                                object_type=object_type,
                                path=path,
                                rel_path=rel_path,
                                realm=realm,
                                site=site,
                                unit=unit,
                                name=name,
                                full=True,
                                resolve=True,
                                **kwargs)
        except UnknownObject as e:
            return
        except Exception as e:
            log_msg = _("Error building full OID: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            logger.critical(log_msg)
            config.raise_exception()
            return

    # Get object type.
    object_type = object_id.object_type

    # Get object UUID.
    object_uuid = uuid
    if not object_uuid:
        object_uuid = get_uuid(object_id)
    # No UUID no object to load.
    if not object_uuid:
        return

    # Try to load instance.
    instance = None
    object_config = read_config(object_id)
    if object_config:
        try:
            instance = get_instance_from_oid(object_id, object_config)
        except OTPmeException as e:
            instance = None
        except Exception as e:
            log_msg = _("Failed to load object: {object_id}: {e}", log=True)[1]
            log_msg = log_msg.format(object_id=object_id, e=e)
            logger.critical(log_msg)
            config.raise_exception()
            return

    # Call policies for the "exists" hook (e.g. auto_disable policy).
    if instance:
        instance_exists = instance.exists(log=log_exists,
                                        run_policies=run_policies)
        if not instance_exists:
            instance = None

    # Add instance to cache if it exists.
    if instance and add_to_cache:
        cache.add_instance(instance, invalidate=False)

    return instance

@match_typing
def get_object_from_cache(
    object_id: Union[oid.OTPmeOid,None]=None,
    uuid: Union[str,None]=None,
    object_type: Union[str,None]=None,
    path: Union[str,None]=None,
    rel_path: Union[str,None]=None,
    realm: Union[str,None]=None,
    site: Union[str,None]=None,
    unit: Union[str,None]=None,
    name: Union[str,None]=None,
    run_policies: bool=False,
    **kwargs
    ):
    """ Get object from cache. """
    global instance_cache_read_times
    # Get logger.
    logger = config.logger
    instance = None
    read_oid = None

    if object_id:
        read_oid = object_id

    if uuid and not object_id:
        read_oid = get_oid(uuid=uuid,
                        realm=realm,
                        site=site,
                        object_type=object_type,
                        full=False,
                        instance=True)
        if not read_oid:
            return

    if read_oid is None:
        try:
            read_oid = oid.get(object_type=object_type,
                                path=path,
                                rel_path=rel_path,
                                realm=realm,
                                site=site,
                                unit=unit,
                                name=name,
                                full=False,
                                resolve=False,
                                **kwargs)
        except UnknownObject as e:
            return
        except Exception as e:
            log_msg = _("Error building read OID: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            logger.critical(log_msg)
            config.raise_exception()
            return

    # Try to get instance from cache.
    # At this stage the read OID is an object of the OID class but
    # it is not resolved to the full OID.
    instance = cache.get_instance(read_oid)
    if not instance:
        return None
    now = time.time()
    # Get the time policies last ran to prevent calling them too
    # frequently. Not the time of the last read: an object read more
    # often than the interval would never get its policies run.
    if run_policies:
        try:
            last_run = instance_cache_read_times[read_oid.read_oid]
        except Exception:
            last_run = 0
        age = now - last_run
        if age > config.backend_policy_interval:
            # Call policies for the "exists" hook (e.g. auto_disable policy).
            instance.run_policies("exists")
            instance_cache_read_times[read_oid.read_oid] = now
    return instance

#def search_ldif(ldif, attribute, value, less_than=False,
#    greater_than=False, search_regex=None, ignore_case=False):
#    """ Search attribute/value pair in list of attributes in LDIF format. """
#    result = []
#
#    if search_regex:
#        try:
#            if ignore_case:
#                search_re = re.compile(search_regex, flags=re.IGNORECASE)
#            else:
#                search_re = re.compile(search_regex)
#        except:
#            return result
#
#    for a in ldif:
#        if a.lower().startswith(f"{attributes.lower()}:")
#            v = a.split(" ")[1:][0]
#            if value:
#                if ignore_case:
#                    if v.lower() == value.lower():
#                        result.append(v)
#                else:
#                    if v == value:
#                        result.append(v)
#            elif search_regex:
#                if search_re.match(v):
#                    result.append(v)
#            elif less_than:
#                if int(v) < int(less_than):
#                    result.append(v)
#            elif greater_than:
#                if int(v) > int(greater_than):
#                    result.append(v)
#    return result

@match_typing
def search(
    return_type: str="uuid",
    return_attributes: Union[List,None]=None,
    **kwargs
    ) -> Union[List,dict]:
    """ Search objects. """
    result = []

    # Search via index.
    _result = do_search(return_type=return_type,
                        return_attributes=return_attributes,
                        **kwargs)

    if return_type == "instance":
        for object_id in _result:
            object_id = oid.get(object_id)
            o = get_object(object_id)
            # Skip objects deleted while search was running.
            if not o:
                continue
            result.append(o)
    elif return_attributes and "instance" in return_attributes:
        for uuid in _result:
            # Skip objects deleted while search was running.
            o = get_object(uuid=uuid)
            if not o:
                continue
            _result[uuid]['instance'] = o
        result = _result
    else:
        result = _result

    return result

@match_typing
@search_cache.cache_function()
def do_search(
    attribute: Union[str,None]=None,
    value: Union[str,None]=None,
    values: Union[List,None]=None,
    attributes: Union[dict,None]=None,
    less_than: Union[int,None]=None,
    greater_than: Union[int,None]=None,
    ignore_case: bool=False,
    object_type: Union[str,None]=None,
    object_types: Union[List,None]=None,
    order_by: Union[str,None]=None,
    reverse_order: bool=False,
    join_search_attr: Union[str,None]=None,
    join_search_val: Union[str,None]=None,
    join_object_type: Union[str,None]=None,
    join_attribute: Union[str,None]=None,
    return_type: str="uuid",
    max_results: int=0,
    size_limit: int=0,
    realm: Union[str,None]=None,
    site: Union[str,None]=None,
    return_attributes: Union[List,None]=None,
    verify_acls: Union[List,None]=None,
    return_acls: Union[List,None]=None,
    return_query_count: bool=False,
    **kwargs
    ) -> Union[List,dict]:
    """ Search objects. """
    if attributes is None:
        attributes = {}

    # What an ACL group grants depends on the type of the object.
    acl_object_types = object_types
    if object_type is not None:
        acl_object_types = [object_type]

    _verify_acls = None
    if verify_acls:
        if not config.auth_token:
            msg = _("Unable to verify ACLs: config.auth_token is None")
            raise OTPmeException(msg)
        _verify_acls = otpme_acl.get_raw_acls(verify_acls, config.auth_token,
                                            object_types=acl_object_types)

    _return_acls = None
    if return_acls:
        if not config.auth_token:
            msg = _("Unable to return ACLs: config.auth_token is None")
            raise OTPmeException(msg)
        _return_acls = otpme_acl.get_raw_acls(return_acls, config.auth_token,
                                            object_types=acl_object_types)

    if return_type == "instance":
        search_return_type = "full_oid"
    else:
        search_return_type = return_type

    # Search via index.
    result = index_search(realm=realm,
                        site=site,
                        verify_acls=_verify_acls,
                        return_acls=_return_acls,
                        attributes=attributes,
                        attribute=attribute,
                        value=value,
                        values=values,
                        less_than=less_than,
                        greater_than=greater_than,
                        order_by=order_by,
                        reverse_order=reverse_order,
                        join_search_val=join_search_val,
                        join_search_attr=join_search_attr,
                        join_object_type=join_object_type,
                        join_attribute=join_attribute,
                        return_type=search_return_type,
                        return_attributes=return_attributes,
                        return_query_count=return_query_count,
                        max_results=max_results,
                        size_limit=size_limit,
                        object_types=object_types,
                        object_type=object_type,
                        **kwargs)

    return result

session_cache = {}

@match_typing
def get_sessions(
    session_id: Union[str,None]=None,
    uuid: Union[str,None]=None,
    user: Union[str,None]=None,
    token: Union[str,None]=None,
    session_type: Union[str,None]=None,
    access_group: Union[str,None]=None,
    return_type: str="uuid",
    return_attributes: Union[List,None]=None,
    ):
    """ Get sessions from backend. """
    search_attrs = {}
    if uuid is not None:
        search_attrs['uuid'] = {'value':uuid}
    if user is not None:
        search_attrs['user_uuid'] = {'value':user}
    if token is not None:
        search_attrs['token_uuid'] = {'value':token}
    if session_id is not None:
        search_attrs['session_id'] = {'value':session_id}
    if access_group is not None:
        search_attrs['accessgroup'] = {'value':access_group}
    if session_type is not None:
        search_attrs['session_type'] = {'value':session_type}
    if not search_attrs:
        search_attrs['uuid'] = {'value':"*"}
    result = search(object_type="session",
                    attributes=search_attrs,
                    return_type=return_type,
                    return_attributes=return_attributes)
    return result

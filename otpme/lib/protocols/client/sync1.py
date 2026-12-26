# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time
import signal
import setproctitle

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import oid
from otpme.lib import json
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import locking
from otpme.lib import filetools
from otpme.lib import nsscache
from otpme.lib import maintenance
from otpme.lib import host_key_pins
from otpme.lib import user_key_pins
from otpme.lib import sign_key_cache
from otpme.lib import multiprocessing
from otpme.lib.sync_cache import SyncCache
from otpme.lib.protocols import status_codes
from otpme.lib.progress import ProgressCounter
from otpme.lib.protocols.otpme_client import OTPmeClient1

from otpme.lib.exceptions import *

LOCK_TYPE = "sync.client"

REGISTER_BEFORE = []
REGISTER_AFTER = []
PROTOCOL_VERSION = "OTPme-sync-1.0"

def register():
    config.register_otpme_protocol("syncd", PROTOCOL_VERSION)
    locking.register_lock_type(LOCK_TYPE, module=__file__)

def get_config_versions_file(realm, site):
    """ Where the versions our code read at the last sync of a site are. """
    return os.path.join(config.sync_dir, "config_versions", realm, f"{site}.json")

def get_noted_config_versions(realm, site):
    """ The object config versions our code read at the last full sync of
    a site, empty if none was noted. Empty reads as version 1 of
    everything, which is what code from before they were counted read. """
    versions_file = get_config_versions_file(realm, site)
    if not os.path.exists(versions_file):
        return {}
    try:
        return json.decode(filetools.read_file(versions_file))
    except Exception:
        return {}

def note_config_versions(realm, site, config_versions):
    """ Write down the versions our code read at a sync of a site. """
    versions_file = get_config_versions_file(realm, site)
    versions_dir = os.path.dirname(versions_file)
    if not os.path.exists(versions_dir):
        filetools.create_dir(path=versions_dir,
                            user=config.user,
                            group=config.group,
                            mode=0o770)
    filetools.create_file(path=versions_file,
                        content=json.encode(config_versions))

def raised_versions(noted_versions, config_versions):
    """ What our code reads a higher version of than noted.

    As the keys of config.get_config_versions(): "user" for the fields
    every user has, "token:hotp" for the fields only a hotp token has.
    """
    raised = []
    for key, version in config_versions.items():
        if version > noted_versions.get(key, 1):
            raised.append(key)
    return sorted(raised)

def taken_down_versions(realm, site, noted_versions, raised):
    """ Of <raised>, what the peer can have taken down for us.

    A peer takes an object down only when it stores it in a higher
    version than our code read. The peer of a node is a node of the site
    synced, and it stores what that site stores: the site says that in
    config_versions. Its nodes write nothing while their code reads
    other versions than the site says (maintenance), and "otpme-site
    upgrade" raises config_versions before it writes an object. So on a
    node only what the site stores above what we read at the last sync,
    for our own site and for any other.

    The copy of another site has config_versions since its nodes send
    it (Site sync fields); a copy without them reads as version 1 for
    everything, and so nothing was taken down.

    A host does not know what its peer stores: a host can lag behind
    its site. All of <raised> there, and when the site is unknown.

    Returns (keys, site_versions): the site versions only on a node of
    our own site, see get_refetch_list(). The copies of another site
    have no version in our index, so there is nothing to ask it.
    """
    if config.host_data['type'] != "node":
        return raised, None
    own_site = realm == config.realm and site == config.site
    if own_site:
        site_object = backend.get_object(object_type="site",
                                        uuid=config.site_uuid)
    else:
        site_object = backend.get_object(object_type="site",
                                        realm=realm,
                                        name=site)
    if not site_object:
        return raised, None
    site_versions = site_object.config_versions or {}
    taken_down = []
    for key in raised:
        if site_versions.get(key, 1) > noted_versions.get(key, 1):
            taken_down.append(key)
    if not own_site:
        return taken_down, None
    return taken_down, site_versions

def get_refetch_list(realm, site, keys, local_sync_list, site_versions=None):
    """ The objects of <local_sync_list> that <keys> stand for.

    "user" stands for every user, "token:hotp" for every hotp token. The
    sub type is not in the OID, so it is asked of our index.

    With <site_versions> (a node of our own site) not those our index
    says are at the version the site stores already. A node that was in
    the cluster while "otpme-site upgrade" ran got every object from the
    cluster journal, with the version in the index (update_version_index()).
    What the notes of the last sync say is no help there: the cluster
    notes nothing, and every object would be fetched again for nothing.
    A copy a sync brought has no version in its index (the views leave
    it out), so it is fetched -- and only such a copy can have been
    taken down for us.
    """
    refetch = set()
    for key in keys:
        if ":" in key:
            object_type, sub_type = key.split(":", 1)
            type_attributes = {
                    f"{object_type}_type" : {
                                            'value' : sub_type,
                                            },
                    }
            index_attribute = "sub_version"
            result = backend.search(object_type=object_type,
                                    attributes=type_attributes,
                                    realm=realm,
                                    site=site,
                                    return_type="full_oid")
            objects = {x for x in result if x in local_sync_list}
        else:
            object_type = key
            type_attributes = {}
            index_attribute = "version"
            objects = {x for x in local_sync_list
                        if oid.get_object_type(x) == object_type}
        if site_versions is not None and objects:
            # The number and not the string: the index holds the version
            # as it was written, an int.
            done_attributes = dict(type_attributes)
            done_attributes[index_attribute] = {
                                        'value' : site_versions.get(key, 1),
                                        }
            done = backend.search(object_type=object_type,
                                attributes=done_attributes,
                                realm=realm,
                                site=site,
                                return_type="full_oid")
            objects -= set(done)
        refetch |= objects
    return refetch

def get_own_realm_site():
    own_host = backend.get_object(uuid=config.uuid)
    if not own_host:
        msg = _("Unknown host: {uuid}")
        msg = msg.format(uuid=config.uuid)
        raise OTPmeException(msg)
    return (own_host.realm, own_host.site)

def validate_received_object(src_site, o):
    """ Make sure its save to write the given object on this node. """
    own_realm, own_site = get_own_realm_site()
    # Get object data.
    object_id = o.oid
    object_type = o.type
    object_realm = o.realm
    object_site = o.site
    # Verify realm objects.
    if object_type == "realm":
        object_name = o.name
        # Make sure the received realm matches the sites realm.
        if object_name != src_site.realm:
            msg = _("Uuuh, received wrong realm for site: {src_site}: {object_id}")
            msg = msg.format(src_site=src_site, object_id=object_id)
            raise OTPmeException(msg)
        # Realm-master nodes should never receive their own realm.
        if config.realm_master_node:
            if object_name == own_realm:
                msg = _("Uuuh remote site sent us our own realm.")
                raise OTPmeException(msg)
        return
    # Verify site objects.
    if object_type == "site":
        object_name = o.name
        # Make sure the received sites realm matches the source sites realm.
        if object_realm != src_site.realm:
            msg = _("Uuuh, received site from wrong realm from site: {src_site}: {object_id}")
            msg = msg.format(src_site=src_site, object_id=object_id)
            raise OTPmeException(msg)
        # Site-master nodes should never receive their own site object.
        if config.master_node:
            if object_realm == own_realm \
            and object_name == own_site:
                msg = _("Uuuh remote site sent us our own site.")
                raise OTPmeException(msg)
        return
    # Make sure the received object is from the right realm/site.
    if object_realm != src_site.realm:
        msg = _("Uuuh received object from wrong realm from site: {src_site}: {object_id}")
        msg = msg.format(src_site=src_site, object_id=object_id)
        raise OTPmeException(msg)
    if object_site != src_site.name:
        msg = _("Uuuh, received object from wrong site from site: {src_site}: {object_id}")
        msg = msg.format(src_site=src_site, object_id=object_id)
        raise OTPmeException(msg)

# What get_sites hands out: the realm, the sites and what is needed to
# start a sync of them.
SITES_OBJECT_TYPES = ("realm", "site", "unit", "node", "ca")

def keep_local_settings(cur_object, new_object, callback):
    """ Give a realm or site received from another site what is ours to
    say about it.

    Set on the instance, and not by the commands (enable_auth() etc.):
    those write the object and hand it to the cluster. The caller writes
    the received config over it right after, on this node alone, and the
    nodes had different objects (2026-11-30). """
    if cur_object.description != new_object.description:
        new_object.description = cur_object.description
        new_object.update_extensions("change_description",
                                    callback=callback)
        new_object.update_index('description', new_object.description)
    for attribute in ("auth_enabled", "sync_enabled"):
        value = bool(getattr(cur_object, attribute))
        if value != bool(getattr(new_object, attribute)):
            setattr(new_object, attribute, value)
            new_object.update_index(attribute, value)

def update_realm_data(logger):
    """ Update realm data cache. """
    from otpme.lib import set_realm_site
    try:
        set_realm_site()
    except Exception as e:
        log_msg = _("Failed to set realm/site: {error}", log=True)[1]
        log_msg = log_msg.format(error=e)
        logger.critical(log_msg)
        return False
    # Update realm data cache file.
    config.update_realm_data()

class OTPmeSyncP1(OTPmeClient1):
    """ Class that implements sync client for protocol OTPme-sync-1.0. """
    def __init__(self, **kwargs):
        self.daemon = "syncd"
        self.name = PROTOCOL_VERSION
        # Get logger.
        self.logger = config.logger
        # Get host type we run on.
        self.host_type = config.host_data['type']
        # Persistent worker pool used by merge_sync_cache(). Populated
        # for the duration of a sync; replaces the original
        # fork-per-object pattern.
        self.mass_add_workers = []
        self.mass_add_work_queue = None
        self.mass_add_result_queue = None
        # Sync progress.
        self.sync_progress = {}
        self.failed_objects = multiprocessing.get_list()
        self.synced_objects = multiprocessing.get_list()
        self.removed_objects = multiprocessing.get_list()
        self.blacklisted_users = multiprocessing.get_list()
        self.last_sync_status_update = 0.0
        super().__init__(self.daemon, **kwargs)

    def update_sync_progress(self, realm, site, sync_type, object_count=0):
        """ Update sync progress. """
        try:
            x_counter = self.sync_progress[realm][site][sync_type]
        except Exception:
            x_counter = None

        if x_counter is None:
            if object_count == 0:
                msg = (_("Need <object_count> on first call."))
                raise OTPmeException(msg)
            x_counter = ProgressCounter(object_count)
        elif object_count > 0:
            x_counter.add_counter(object_count)
            return

        last_update_age = time.time() - self.last_sync_status_update
        if last_update_age >= 3:
            self.last_sync_status_update = time.time()
            # Set sync status. If progress is 0, sync start time gets set.
            config.update_sync_status(realm=realm,
                                    site=site,
                                    status="running",
                                    sync_type=sync_type,
                                    progress=x_counter.progress)
        # Increase counter.
        x_counter.count()

        if not realm in self.sync_progress:
            self.sync_progress[realm] = {}
        if not site in self.sync_progress[realm]:
            self.sync_progress[realm][site] = {}

        self.sync_progress[realm][site][sync_type] = x_counter

    def send_sync_list_checksum(self, realm, site, sync_params,
        object_types=None, checksum=None):
        """ Try to update sync list checksum on peer node. """
        try_count = 0
        max_tries = 3
        command_args = {
                    'realm'         : realm,
                    'site'          : site,
                    'checksum'      : checksum,
                    }
        command_args.update(sync_params)
        log_msg = _("Updating sync list checksum on peer node: {checksum}", log=True)[1]
        log_msg = log_msg.format(checksum=checksum)
        self.logger.debug(log_msg)
        while try_count < max_tries:
            status, \
            status_code, \
            response, \
            binary_data = self.connection.send("add_sync_list_checksum", command_args)

            if status_code == status_codes.SITE_MAINTENANCE:
                raise SiteMaintenance(response)
            if status_code == status_codes.NO_MASTER_NODE:
                raise NoMasterNode(response)
            if status_code == status_codes.PERMISSION_DENIED:
                msg = _("Permission denied: {realm}/{site}")
                msg = msg.format(realm=realm, site=site)
                raise PermissionDenied(msg)
            if status_code == status_codes.SYNC_DISABLED:
                msg = _("Peer site disabled synchronization with us: {realm}/{site}")
                msg = msg.format(realm=realm, site=site)
                raise SyncDisabled(msg)
            if status:
                return response
            try_count += 1
            log_msg = _("Error sending sync list checksum to peer: {response}", log=True)[1]
            log_msg = log_msg.format(response=response)
            self.logger.error(log_msg)
            log_msg = _("Retrying ({try_count}/{max_tries})", log=True)[1]
            log_msg = log_msg.format(try_count=try_count, max_tries=max_tries)
            self.logger.error(log_msg)
            time.sleep(1)
        msg = _("Failed to send sync list checksum after {max_tries} tries: {realm}/{site}")
        msg = msg.format(max_tries=max_tries, realm=realm, site=site)
        raise OTPmeException(msg)

    def get_remote_sync_list(self, realm, site, sync_params):
        """ Try to get remote sync list. """
        try_count = 0
        max_tries = 3
        command_args = {
                    'realm'             : realm,
                    'site'              : site,
                    }
        command_args.update(sync_params)
        # A host gets the other hosts only to pin their keys, see the
        # sync server and remove_other_hosts().
        command_args['pin_host_keys'] = bool(config.pin_host_keys)
        log_msg = _("Requesting sync list from peer.", log=True)[1]
        self.logger.debug(log_msg)
        while try_count < max_tries:
            status, \
            status_code, \
            response, \
            binary_data = self.connection.send("get_sync_list", command_args)
            if status_code == status_codes.SITE_MAINTENANCE:
                raise SiteMaintenance(response)
            if status_code == status_codes.NO_MASTER_NODE:
                raise NoMasterNode(response)
            if status_code == status_codes.PERMISSION_DENIED:
                msg = _("Permission denied: {realm}/{site}")
                msg = msg.format(realm=realm, site=site)
                raise PermissionDenied(msg)
            if status_code == status_codes.SYNC_DISABLED:
                msg = _("Peer site disabled synchronization with us: {realm}/{site}")
                msg = msg.format(realm=realm, site=site)
                raise SyncDisabled(msg)
            if status_code == status_codes.UNKNOWN_OBJECT:
                msg, \
                log_msg = _("Peer site does not own object: {realm}/{site}",  log=True)
                msg = msg.format(realm=realm, site=site)
                log_msg = log_msg.format(realm=realm, site=site)
                self.logger.warning(log_msg)
                raise UnknownObject(msg)
            if status:
                return response
            try_count += 1
            log_msg = _("Error receiving sync list from peer: {response}", log=True)[1]
            log_msg = log_msg.format(response=response)
            self.logger.error(log_msg)
            log_msg = _("Retrying ({try_count}/{max_tries})", log=True)[1]
            log_msg = log_msg.format(try_count=try_count, max_tries=max_tries)
            self.logger.error(log_msg)
            time.sleep(1)
        msg = _("Failed to receive sync list after {max_tries} tries: {realm}/{site}")
        msg = msg.format(max_tries=max_tries, realm=realm, site=site)
        raise OTPmeException(msg)

    def get_last_used_timestamps(self, sync_params):
        """ Try to get last used timestamps from remote. """
        try_count = 0
        max_tries = 3
        command_args = {}
        command_args.update(sync_params)
        log_msg = _("Requesting last used timestamps from peer.", log=True)[1]
        self.logger.debug(log_msg)
        while True:
            status, \
            status_code, \
            response, \
            binary_data = self.connection.send("get_last_used", command_args)
            if status_code == status_codes.NO_MASTER_NODE:
                raise NoMasterNode(response)
            if status_code == status_codes.PERMISSION_DENIED:
                msg = _("Permission denied.")
                raise PermissionDenied(msg)
            if status_code == status_codes.SYNC_DISABLED:
                msg = _("Peer site disabled synchronization with us.")
                raise SyncDisabled(msg)
            if status:
                return response
            try_count += 1
            log_msg = _("Error receiving last used timestamps from peer: {response}", log=True)[1]
            log_msg = log_msg.format(response=response)
            self.logger.error(log_msg)
            log_msg = _("Retrying ({try_count}/{max_tries})", log=True)[1]
            log_msg = log_msg.format(try_count=try_count, max_tries=max_tries)
            self.logger.error(log_msg)

            if try_count >= max_tries:
                msg = _("Failed to receive last used timestamps from peer.")
                raise OTPmeException(msg)
            time.sleep(1)

    def sync_last_used(self, realm, site):
        # Acquire sync lock.
        lock_id = f"sync_last_used:{realm}/{site}"
        sync_lock = locking.acquire_lock(lock_type=LOCK_TYPE, lock_id=lock_id)
        try:
            result = self._sync_last_used(realm, site)
        finally:
            sync_lock.release_lock()
        # Update sync status.
        config.update_sync_status(realm=realm,
                                site=site,
                                status=result,
                                sync_type="last_used")
        return result

    def _sync_last_used(self, realm, site):
        """ Sync last used times. """
        log_msg = _("Syncing last used times...", log=True)[1]
        self.logger.info(log_msg)
        # Get sync parameters.
        this_host = backend.get_object(uuid=config.uuid)
        sync_params = this_host.get_sync_parameters(realm, site, self.connection.peer.uuid)
        sync_object_types = sync_params['object_types']
        # Get timestamps from peer.
        remote_last_used = self.get_last_used_timestamps(sync_params=sync_params)
        # Count objects.
        object_count = 0
        for x_type in remote_last_used:
            object_count += len(remote_last_used[x_type])
        # Update progress.
        self.update_sync_progress(realm=realm,
                                site=site,
                                sync_type="last_used",
                                object_count=object_count)
        # Ours of the objects of that site, which is not ours when we
        # sync with another one.
        local_last_used = backend.get_last_used_times(sync_object_types,
                                                    realm=realm,
                                                    site=site)
        # Process last used timestamps from peer.
        for x_type in remote_last_used:
            if x_type not in sync_object_types:
                log_msg = _("Got not requested object type from peer: {x_type}", log=True)[1]
                log_msg = log_msg.format(x_type=x_type)
                self.logger.warning(log_msg)
                continue
            updates = {}
            for x_uuid in remote_last_used[x_type]:
                try:
                    timestamp = remote_last_used[x_type][x_uuid]
                except Exception:
                    log_msg = _("Remote last used data misses timestamp: {x_uuid}", log=True)[1]
                    log_msg = log_msg.format(x_uuid=x_uuid)
                    self.logger.warning(log_msg)
                    continue
                try:
                    local_last_used_time = local_last_used[x_type][x_uuid]
                except Exception:
                    local_last_used_time = 0
                # Only a later use is news, see set_last_used_times().
                try:
                    if float(timestamp) <= float(local_last_used_time):
                        continue
                except (TypeError, ValueError):
                    log_msg = _("Remote last used data has invalid timestamp: {x_uuid}", log=True)[1]
                    log_msg = log_msg.format(x_uuid=x_uuid)
                    self.logger.warning(log_msg)
                    continue
                # Update progress.
                self.update_sync_progress(realm=realm,
                                        site=site,
                                        sync_type="last_used")
                # Get attributes to verify
                return_attrs = ['realm', 'site']
                x_attrs = backend.search(object_type=x_type,
                                        attribute="uuid",
                                        value=x_uuid,
                                        return_attributes=return_attrs)
                if not x_attrs:
                    log_msg = _("Got unknown UUID from peer: {x_uuid}", log=True)[1]
                    log_msg = log_msg.format(x_uuid=x_uuid)
                    self.logger.warning(log_msg)
                    continue
                x_realm = x_attrs[x_uuid]['realm']
                if x_realm != realm:
                    log_msg = _("Got UUID for not requested realm: {x_realm}: {x_uuid}", log=True)[1]
                    log_msg = log_msg.format(x_realm=x_realm, x_uuid=x_uuid)
                    self.logger.warning(log_msg)
                    continue
                x_site = x_attrs[x_uuid]['site']
                if x_site != site:
                    log_msg = _("Got UUID for not requested site: {x_site}: {x_uuid}", log=True)[1]
                    log_msg = log_msg.format(x_site=x_site, x_uuid=x_uuid)
                    self.logger.warning(log_msg)
                    continue
                updates[x_uuid] = timestamp
            # Finally set last used times.
            if updates:
                backend.set_last_used_times(x_type, updates)
        return True

    def sync_own_last_used(self, realm, site):
        """ Take the last used times another site has of our objects.

        A user of ours who logs in there is used there, and only the
        nodes of that site get the time. Without it he would count as
        unused here, and an "unused" auto-disable would disable a user
        who is used every day. Every node asks for itself, as it syncs
        the other sites itself.

        A peer that does not know the command yet answers with an
        error, which is raised; the caller logs it.
        """
        lock_id = f"sync_own_last_used:{realm}/{site}"
        sync_lock = locking.acquire_lock(lock_type=LOCK_TYPE, lock_id=lock_id)
        try:
            return self._sync_own_last_used()
        finally:
            sync_lock.release_lock()

    def _sync_own_last_used(self):
        log_msg = _("Syncing last used times of our objects...", log=True)[1]
        self.logger.info(log_msg)
        status, \
        status_code, \
        remote_last_used, \
        binary_data = self.connection.send("get_peer_last_used", {})
        if status_code == status_codes.NO_MASTER_NODE:
            raise NoMasterNode(remote_last_used)
        if status_code == status_codes.PERMISSION_DENIED:
            msg = _("Permission denied.")
            raise PermissionDenied(msg)
        if status_code == status_codes.SYNC_DISABLED:
            msg = _("Peer site disabled synchronization with us.")
            raise SyncDisabled(msg)
        if not status:
            msg = _("Failed to receive last used timestamps from peer: {response}")
            msg = msg.format(response=remote_last_used)
            raise OTPmeException(msg)
        if not isinstance(remote_last_used, dict):
            msg = _("Invalid last used data from peer.")
            raise OTPmeException(msg)
        object_types = list(remote_last_used)
        local_last_used = backend.get_last_used_times(object_types)
        for x_type in object_types:
            if x_type not in config.object_types:
                log_msg = _("Got unknown object type from peer: {x_type}", log=True)[1]
                log_msg = log_msg.format(x_type=x_type)
                self.logger.warning(log_msg)
                continue
            local_times = local_last_used.get(x_type, {})
            updates = {}
            for x_uuid, timestamp in remote_last_used[x_type].items():
                local_time = local_times.get(x_uuid)
                # Only a later use is news, see set_last_used_times(),
                # and never used there is none at all. The peer has a
                # time of 0 for each of our objects nobody used there,
                # and taking them for the ones never used here asked the
                # index for every one of them and wrote thousands of
                # zeros.
                try:
                    if float(timestamp) <= 0:
                        continue
                    if local_time is not None \
                    and float(timestamp) <= float(local_time):
                        continue
                except (TypeError, ValueError):
                    log_msg = _("Remote last used data has invalid timestamp: {x_uuid}", log=True)[1]
                    log_msg = log_msg.format(x_uuid=x_uuid)
                    self.logger.warning(log_msg)
                    continue
                # An object we have a time of is one of ours (the times
                # above are of our site). One that was never used here
                # has none, so it has to be asked.
                if local_time is None:
                    x_attrs = backend.search(object_type=x_type,
                                            attribute="uuid",
                                            value=x_uuid,
                                            return_attributes=['realm', 'site'])
                    if not x_attrs:
                        continue
                    if x_attrs[x_uuid]['realm'] != config.realm:
                        continue
                    if x_attrs[x_uuid]['site'] != config.site:
                        continue
                updates[x_uuid] = timestamp
            if updates:
                backend.set_last_used_times(x_type, updates)
        return True

    def sync_objects(self, realm, site, resync=False, max_tries=5,
        skip_object_deletion=True, sync_last_used=False,
        sync_older_objects=False, ignore_changed_objects=False,
        remove_orphan_objects=False):
        # The peer takes what it stores in a higher version down to what
        # our code reads, and keeps the checksum of what it stores (see
        # OTPmeObject.downgrade_sync_config()). So we fetch an object again
        # when it changes there, and not when our code reads more than it
        # did: what we hold stays what we were handed. Where a step down
        # left something out, it would be missing until the object
        # changed. After an update of our code the objects of what it
        # reads more of are fetched once, for each site, as far as the
        # site stores them above what we read (taken_down_versions()).
        config_versions = config.get_config_versions()
        refetch_versions = []
        site_versions = None
        if self.connection and not resync:
            noted_versions = get_noted_config_versions(realm, site)
            raised = raised_versions(noted_versions, config_versions)
            if raised:
                refetch_versions, \
                site_versions = taken_down_versions(realm, site,
                                                    noted_versions, raised)
                # Said at info level where objects are fetched, and that
                # is known once _sync_objects() has left out those that
                # are at the version already (get_refetch_list()).
                if not refetch_versions:
                    log_msg = _("Our code reads newer object config versions, but nothing was taken down for us: {realm}/{site}: {versions}", log=True)[1]
                    log_msg = log_msg.format(realm=realm, site=site,
                                            versions=", ".join(raised))
                    self.logger.debug(log_msg)
        # Acquire sync lock.
        lock_id = f"sync_objects:{realm}/{site}"
        sync_lock = locking.acquire_lock(lock_type=LOCK_TYPE, lock_id=lock_id)
        try:
            result = self._sync_objects(realm, site,
                                resync=resync, max_tries=max_tries,
                                refetch_versions=refetch_versions,
                                site_versions=site_versions,
                                sync_older_objects=sync_older_objects,
                                skip_object_deletion=skip_object_deletion,
                                remove_orphan_objects=remove_orphan_objects,
                                ignore_changed_objects=ignore_changed_objects)
        finally:
            sync_lock.release_lock()
        # Noted only after a sync that went through: one cut short is
        # done again in full the next time.
        if self.connection and result is True:
            try:
                note_config_versions(realm, site, config_versions)
            except Exception as e:
                log_msg = _("Failed to note object config versions of sync: {realm}/{site}: {error}", log=True)[1]
                log_msg = log_msg.format(realm=realm, site=site, error=e)
                self.logger.warning(log_msg)
        # Write down the key of every host we hold a copy of, not only
        # of the ones this round brought: a sync fetches what changed,
        # so a host that was already in step never reaches the worker,
        # and switching PIN_HOST_KEYS on would leave us with no key
        # written down for any of them -- and no session to any of them
        # either.
        # On hosts only: a node holds the tree, and whoever controls it
        # controls what would be written down there as well.
        if config.pin_host_keys and config.host_data['type'] == "host":
            self.note_host_keys()
        # Without them a host gets its own host object only (see the sync
        # server), and the copies of the others from before are not in
        # any sync list any more to be removed by it.
        if self.connection and result is not False:
            if not config.pin_host_keys and config.host_data['type'] == "host":
                if realm == config.realm and site == config.site:
                    self.remove_other_hosts(realm, site)
        # The same for the encrypt keys of users, on hosts only.
        if config.pin_user_keys and config.host_data['type'] == "host":
            self.note_user_keys()
        # Update sync status.
        config.update_sync_status(realm=realm,
                                site=site,
                                status=result,
                                sync_type="objects")
        # Sync object last used timestamps. Of another site as well: the
        # logins on it are what its objects were last used by, and an
        # object that is to be disabled when unused must not count as
        # unused here because it was used there.
        if sync_last_used:
            if result is not False:
                try:
                    self.sync_last_used(realm, site)
                except Exception as e:
                    log_msg = _("Failed to sync last used times: {realm}/{site}: {error}", log=True)[1]
                    log_msg = log_msg.format(realm=realm, site=site, error=e)
                    self.logger.warning(log_msg)
                # And the other way: the times that site has of ours.
                # A site of our realm only, see get_peer_last_used_times(),
                # and only from a node of it. A node that is not master
                # syncs the other sites from the master of our site; the
                # master takes them from that site, and we get them with
                # the sync of our own site.
                peer = self.connection.peer
                if realm == config.realm \
                and site != config.site \
                and peer is not None \
                and peer.realm == realm \
                and peer.site == site:
                    try:
                        self.sync_own_last_used(realm, site)
                    except Exception as e:
                        log_msg = _("Failed to sync last used times of our objects: {realm}/{site}: {error}", log=True)[1]
                        log_msg = log_msg.format(realm=realm, site=site, error=e)
                        self.logger.warning(log_msg)
        return result

    def get_indexed_keys(self, object_types, key_attribute):
        """ The keys of all objects of the given types, from the index.

        As {uuid: (name, key)}. One search and not an instance per
        object: there can be many hosts and very many users, and this
        runs after every sync.
        """
        keys = {}
        for object_type in object_types:
            result = backend.search(object_type=object_type,
                                    attribute="uuid",
                                    value="*",
                                    return_attributes=['name', key_attribute])
            for x_uuid in result:
                x_name = result[x_uuid].get('name')
                x_key = result[x_uuid].get(key_attribute)
                if isinstance(x_key, list):
                    x_key = x_key[0] if x_key else None
                keys[x_uuid] = (x_name, x_key)
        return keys

    def note_keys(self, pins, object_types, key_attribute, what):
        """ Write down the keys we have not seen yet, see note_host_keys(). """
        try:
            keys = self.get_indexed_keys(object_types, key_attribute)
        except Exception as e:
            log_msg = _("Unable to look for keys: {what}: {e}", log=True)[1]
            log_msg = log_msg.format(what=what, e=e)
            self.logger.warning(log_msg)
            return
        for x_uuid in sorted(keys):
            x_name, x_key = keys[x_uuid]
            try:
                said = pins.note_key(x_uuid, x_key)
            except Exception as e:
                log_msg = _("Unable to note key: {what}: {name}: {e}", log=True)[1]
                log_msg = log_msg.format(what=what, name=x_name, e=e)
                self.logger.critical(log_msg)
                continue
            if said == "changed":
                # Said out loud: nothing happens until somebody runs
                # update_host_keys or update_user_keys.
                log_msg = _("Key changed, take it over with update_{what}_keys: {name}", log=True)[1]
                log_msg = log_msg.format(what=what, name=x_name)
                self.logger.warning(log_msg)
            elif said == "pinned":
                log_msg = _("Key written down: {what}: {name}", log=True)[1]
                log_msg = log_msg.format(what=what, name=x_name)
                self.logger.info(log_msg)

    def note_host_keys(self):
        """ Write down the key of every host we hold a copy of.

        Run after a sync rather than per object, because a sync only
        fetches what changed: a host that was already in step is never
        handed to a worker, and the key of a host that was synced
        before PIN_HOST_KEYS was switched on would never be written
        down at all. Read from the index, see get_indexed_keys().

        Nothing is replaced here. A key that differs from the one
        written down is said out loud and nothing else: taking it over
        is update_host_keys', and it reads the key off the host object
        itself when it runs -- see host_key_pins.note_key().

        Nothing is taken away either, not even the key of a host that
        is gone. Whoever controls a node could otherwise delete a host
        and add it again with the same uuid and a key of their own.
        Pins of hosts that are gone are removed by hand, with
        update_host_keys.
        """
        self.note_keys(host_key_pins, ["host", "node"], "public_key", "host")

    def note_user_keys(self):
        """ Write down the encrypt key of every user we hold a copy of.

        The same as note_host_keys() for the keys otpme-pass encrypts
        for, see user_key_pins.py. On hosts only: a node holds the tree
        and is no place to open passwords.
        """
        self.note_keys(user_key_pins, ["user"], "encrypt_public_key", "user")

    def remove_other_hosts(self, realm, site):
        """ Remove the copies of other hosts, on a host without PIN_HOST_KEYS.

        It gets its own host object only (see the sync server). The ones
        it got before are in no sync list any more, so no sync removes
        them, and a remote access session would still be checked against
        what they said when they were last synced here.
        """
        result = backend.search(object_type="host",
                                attribute="uuid",
                                value="*",
                                realm=realm,
                                site=site,
                                return_attributes=['uuid', 'full_oid'])
        for x_uuid in result:
            if x_uuid == config.uuid:
                continue
            x_oid = oid.get(object_id=result[x_uuid]['full_oid'])
            try:
                backend.delete_object(x_oid)
            except Exception as e:
                log_msg = _("Failed to remove copy of other host: {oid}: {error}", log=True)[1]
                log_msg = log_msg.format(oid=x_oid, error=e)
                self.logger.warning(log_msg)
                continue
            log_msg = _("Removed copy of other host: {oid}", log=True)[1]
            log_msg = log_msg.format(oid=x_oid)
            self.logger.info(log_msg)

    def _sync_objects(self, realm, site, resync=False, max_tries=5,
        sync_older_objects=False, ignore_changed_objects=False,
        skip_object_deletion=True, remove_orphan_objects=False,
        refetch_versions=None, site_versions=None):
        """ Sync objects with peer.

        <refetch_versions> are keys of config.get_config_versions() whose
        objects are fetched again, see sync_objects(); <site_versions>
        leaves out those already at the version of the site, see
        get_refetch_list().
        """
        exit_status = True
        received_objects = 0
        sync_success = False

        log_msg = _("Checking for orphan sync cache {realm}/{site}...", log=True)[1]
        if self.connection:
            log_msg = _("Starting sync of {realm}/{site} ({socket_uri})", log=True)[1]
            log_msg = log_msg.format(realm=realm, site=site, socket_uri=self.connection.socket_uri)
        else:
            log_msg = log_msg.format(realm=realm, site=site)
        self.logger.info(log_msg)

        if not config.master_key:
            msg, log_msg = _("Missing AES master key. Unable to start sync.", log=True)
            self.logger.critical(log_msg)
            raise Exception(msg)

        # Our on-disk sync cache (e.g. from last failed sync).
        self.sync_cache = SyncCache(realm=realm, site=site,
                                    protocol=self.name)
        # Load sync cache
        self.sync_cache.load()

        # Try to merge sync cache if we got no connection.
        if self.connection is None:
            # If there is no sync cache and no connection there was no
            # successful sync.
            if not self.sync_cache.remote_sync_list:
                return False
            remote_object_count = len(self.sync_cache.remote_sync_list) * 2
            self.update_sync_progress(realm=realm,
                                    site=site,
                                    sync_type="objects",
                                    object_count=remote_object_count)
            merge_success = self.merge_sync_cache(realm, site,
                    sync_older_objects=sync_older_objects,
                    skip_object_deletion=skip_object_deletion)
            # A merge that did not get everything in keeps its cache.
            if merge_success:
                self.sync_cache.clear()
            return

        # Get data to build sync list.
        this_host = backend.get_object(uuid=config.uuid)
        sync_params = this_host.get_sync_parameters(realm, site, self.connection.peer.uuid)

        # Try to get sync list checksum and sync paramerters from peer.
        try:
            sync_list_response = self.get_remote_sync_list(realm=realm,
                                                        site=site,
                                                        sync_params=sync_params)
        except PermissionDenied:
            # Pass on exception to calling method.
            raise
        except SyncDisabled:
            # Pass on exception to calling method.
            raise
        except UnknownObject:
            # Skip unknown sites.
            return True
        except OTPmeException as e:
            log_msg = _("Error getting remote sync list: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            self.logger.critical(log_msg)
            return False
        # Get sync parameters from response.
        sync_params = sync_list_response['sync_params']
        skip_list = sync_params['skip_list']
        skip_admin = sync_params['skip_admin']
        skip_users = sync_params['skip_users']
        sync_object_types = sync_params['object_types']
        include_templates = sync_params['include_templates']
        remote_sync_list = sync_list_response['sync_list']
        remote_sync_list_checksum = sync_list_response['sync_list_checksum']
        try:
            include_uuids = sync_params['include_uuids']
        except Exception:
            include_uuids = None
        try:
            checksum_only_types= sync_params['checksum_only_types']
        except Exception:
            checksum_only_types = None
        # Set sync parameters to cache.
        self.sync_cache.sync_parameters = sync_params

        # Get local sync list and checksum.
        local_sync_list, \
        local_sync_list_checksum = backend.get_sync_list(realm=realm,
                                        site=site,
                                        skip_list=skip_list,
                                        skip_users=skip_users,
                                        skip_admin=skip_admin,
                                        include_templates=include_templates,
                                        include_uuids=include_uuids,
                                        object_types=sync_object_types,
                                        checksum_only_types=checksum_only_types,
                                        quiet=True)
        if resync:
            local_sync_list = []
            remote_sync_list_checksum = "RESYNC"
        elif refetch_versions:
            # Left out of what we hold, so they count as changed.
            refetch = get_refetch_list(realm, site, refetch_versions,
                                        local_sync_list,
                                        site_versions=site_versions)
            if not refetch:
                log_msg = _("Objects of newer config versions are at that version already: {realm}/{site}: {versions}", log=True)[1]
                log_msg = log_msg.format(realm=realm, site=site,
                                        versions=", ".join(refetch_versions))
                self.logger.debug(log_msg)
            if refetch:
                log_msg = _("Fetching {count} objects again for newer config versions: {realm}/{site}: {versions}", log=True)[1]
                log_msg = log_msg.format(count=len(refetch),
                                        realm=realm,
                                        site=site,
                                        versions=", ".join(refetch_versions))
                self.logger.info(log_msg)
                local_sync_list = {x: local_sync_list[x]
                                    for x in local_sync_list
                                    if x not in refetch}
                remote_sync_list_checksum = "REFETCH"

        # Do not enter while loop below if we are in sync with remote site.
        if local_sync_list_checksum == remote_sync_list_checksum:
            try_count = 0
            max_tries = 0
        else:
            try_count = 0
            # Get sync list to calculate progress stuff.
            try:
                sync_list_response = self.get_remote_sync_list(realm=realm,
                                                            site=site,
                                                            sync_params=sync_params)
            except PermissionDenied:
                # Pass on exception to calling method.
                raise
            except SyncDisabled:
                # Pass on exception to calling method.
                raise
            except UnknownObject:
                # Skip unknown sites.
                return True
            except Exception as e:
                log_msg = _("Error getting remote sync list: {e}", log=True)[1]
                log_msg = log_msg.format(e=e)
                self.logger.critical(log_msg)
                config.raise_exception()
                return False
            remote_sync_list = sync_list_response['sync_list']
            # We loop two times over the remote object list. So we need to add
            # this to the progress calculation.
            remote_object_count = len(remote_sync_list) * 2
            self.update_sync_progress(realm=realm,
                                    site=site,
                                    sync_type="objects",
                                    object_count=remote_object_count)
            # Mark ourself as currently "syncing".
            try:
                self.send_sync_list_checksum(realm=realm,
                                            site=site,
                                            sync_params=sync_params,
                                            checksum=config.SYNCING_STATUS_STRING)
            except PermissionDenied:
                # Pass on exception to calling method.
                raise
            except SyncDisabled:
                # Pass on exception to calling method.
                raise
            except Exception as e:
                log_msg = _("Error sending sync list to peer: {e}", log=True)[1]
                log_msg = log_msg.format(e=e)
                self.logger.critical(log_msg)
                config.raise_exception()
                return False

        # What the sync cache already holds, by checksum. Reading the
        # configs back just to compare one would pull every object into
        # memory a second time, so the checksums come from the remote
        # sync list the run that filled the cache left behind, and we
        # keep them up to date as objects arrive.
        cache_checksums = {}
        cached_remote_sync_list = self.sync_cache.remote_sync_list
        if cached_remote_sync_list:
            for cached_object_id in self.sync_cache:
                try:
                    cache_checksums[cached_object_id] = cached_remote_sync_list[cached_object_id]
                except KeyError:
                    pass
        cached_remote_sync_list = None

        # Write the sync lists before a single object is fetched, not
        # once the run is through. They are what makes the cache
        # readable: without them merge_sync_cache() cannot tell what
        # the files in it were meant to be and gives up at once. A
        # daemon that is stopped or killed mid sync would otherwise
        # leave a full cache that nobody can use.
        if max_tries > 0:
            self.sync_cache.local_sync_list = local_sync_list
            self.sync_cache.remote_sync_list = remote_sync_list

        changed_object = False
        while try_count < max_tries:
            try_count += 1
            log_msg = _("Config checksums differ: local={local_sync_list_checksum} remote={remote_sync_list_checksum}", log=True)[1]
            log_msg = log_msg.format(local_sync_list_checksum=local_sync_list_checksum, remote_sync_list_checksum=remote_sync_list_checksum)
            self.logger.info(log_msg)
            log_msg = _("Starting sync try {try_count}/{max_tries}", log=True)[1]
            log_msg = log_msg.format(try_count=try_count, max_tries=max_tries)
            self.logger.info(log_msg)

            # Get new remote sync list. The first call is done outsite this loop
            # because we need to know how many remote objects we will handle to
            # calculate a proper progress.
            if try_count > 1:
                try:
                    sync_list_response = self.get_remote_sync_list(realm=realm,
                                                                site=site,
                                                                sync_params=sync_params)
                except PermissionDenied:
                    # Pass on exception to calling method.
                    raise
                except SyncDisabled:
                    # Pass on exception to calling method.
                    raise
                except UnknownObject:
                    # Skip unknown sites.
                    return True
                except Exception as e:
                    log_msg = _("Error getting remote sync list: {e}", log=True)[1]
                    log_msg = log_msg.format(e=e)
                    self.logger.critical(log_msg)
                    config.raise_exception()
                    return False
            remote_sync_list = sync_list_response['sync_list']

            log_msg = _("Syncing remote objects...", log=True)[1]
            self.logger.info(log_msg)

            # Get objects to be synced.
            object_count = 0
            _sync_objects = {}
            for object_id in sorted(remote_sync_list):
                # Get checksum.
                remote_checksum = remote_sync_list[object_id]
                try:
                    local_checksum = local_sync_list[object_id]
                except Exception as e:
                    # If we do not have this object set it to None to
                    # get it updated.
                    local_checksum = None
                # What we already pulled, in this run or in one that
                # failed before us, is newer than what is on disk: the
                # merge happens once the whole sync went through, so
                # until then the local sync list still shows the old
                # object. Without this a single object that changes
                # mid sync costs another full download of every object.
                if object_id in self.sync_cache:
                    try:
                        local_checksum = cache_checksums[object_id]
                    except KeyError:
                        # No list to take the checksum from, so ask the
                        # config itself.
                        try:
                            local_checksum = self.sync_cache[object_id]['SYNC_CHECKSUM']
                        except Exception:
                            pass

                # Check if we need to update this object.
                if remote_checksum == local_checksum:
                    continue
                # Add object to be synced.
                object_type = oid.get_object_type(object_id)
                try:
                    sync_data = _sync_objects[object_type]
                except Exception:
                    sync_data = {}
                sync_data[object_id] = {}
                sync_data[object_id]['local_checksum'] = local_checksum
                sync_data[object_id]['remote_checksum'] = remote_checksum
                _sync_objects[object_type] = sync_data
                object_count += 1

            # Get objects in receive order. We sync objects that can have
            # tokens assigned at the end because chances are higher that
            # they change while syncing.
            # Sync objects.
            object_counter = 0
            for object_type in config.object_sync_order:
                try:
                    object_list = _sync_objects[object_type]
                except Exception:
                    continue
                for object_id in sorted(object_list):
                    # Count.
                    object_counter += 1
                    # Increase progress.
                    self.update_sync_progress(realm=realm,
                                            site=site,
                                            sync_type="objects")

                    # Check if object is already in sync cache. What is
                    # not in there we may well have on our site, and it
                    # is worth looking: the peer answers with USE_LOCAL
                    # for every attribute whose checksum matches ours,
                    # and for a user carrying a changelog that is most
                    # of the object.
                    #
                    # The cache answers a miss with None rather than an
                    # exception, so the local config was never read
                    # here and every object came over in full.
                    object_config = self.sync_cache[object_id]
                    if object_config is None:
                        # Only worth a read if we have the object at
                        # all -- the checksum that put it on this list
                        # already says so, and on a first sync that is
                        # none of them.
                        if object_list[object_id]['local_checksum'] is not None:
                            try:
                                # The OIDs of the remote sync list are
                                # strings, read_config() takes an OID.
                                object_config = backend.read_config(oid.get(object_id))
                            except Exception as e:
                                log_msg = _("Failed to read local object config: {object_id}: {e}", log=True)[1]
                                log_msg = log_msg.format(object_id=object_id, e=e)
                                self.logger.warning(log_msg)
                                object_config = None

                    # Build attribute checksums. They are used by the remote
                    # site to transfer only changed parameters of the object
                    # config.
                    object_checksums = {}
                    if object_config:
                        for attribute in object_config:
                            value = str(object_config[attribute])
                            checksum = stuff.gen_md5(value)
                            object_checksums[attribute] = checksum
                        log_msg = _("Syncing remote object ({object_counter}/{object_count}): {object_id}", log=True)[1]
                        log_msg = log_msg.format(object_counter=object_counter, object_count=object_count, object_id=object_id)
                    else:
                        log_msg = _("Receiving remote object ({object_counter}/{object_count}): {object_id}", log=True)[1]
                        log_msg = log_msg.format(object_counter=object_counter, object_count=object_count, object_id=object_id)
                    if config.debug_level("sync") > 0:
                        self.logger.info(log_msg)
                    else:
                        print_processed_msg = False
                        x_count = object_counter / 10
                        if not x_count % 1:
                            print_processed_msg = True
                        if object_counter == object_count:
                            print_processed_msg = True
                        if print_processed_msg:
                            log_msg = _("Received {object_counter}/{object_count} objects...", log=True)[1]
                            log_msg = log_msg.format(object_counter=object_counter, object_count=object_count)
                            self.logger.info(log_msg)

                    command_args = {}
                    command_args['realm'] = realm
                    command_args['site'] = site
                    command_args['object_id'] = object_id
                    command_args['object_checksums'] = object_checksums
                    # What our code reads: the peer takes the object
                    # down to it where it stores a newer version.
                    command_args['config_versions'] = config.get_config_versions()
                    command_args.update(sync_params)

                    status, \
                    status_code, \
                    response, \
                    binary_data = self.connection.send("get_object", command_args)

                    # The peer went into maintenance while we were at it.
                    if status_code == status_codes.SITE_MAINTENANCE:
                        raise SiteMaintenance(response)
                    # Or into a master node election.
                    if status_code == status_codes.NO_MASTER_NODE:
                        raise NoMasterNode(response)
                    if not status:
                        log_msg = _("Error receiving object {object_id}: {response}", log=True)[1]
                        log_msg = log_msg.format(object_id=object_id, response=response)
                        self.logger.warning(log_msg)
                        # Make sure we try again.
                        remote_sync_list_checksum = None
                        continue

                    if response == "SYNC_UNKNOWN_OBJECT":
                        log_msg = _("Object deleted on remote site while syncing: {object_id}", log=True)[1]
                        log_msg = log_msg.format(object_id=object_id)
                        self.logger.warning(log_msg)
                    else:
                        new_checksum = response['checksum']
                        new_object_config = response['object_config']
                        if not ignore_changed_objects:
                            # Make sure object has not changed while synching.
                            old_checksum = object_list[object_id]['remote_checksum']
                            if new_checksum != old_checksum:
                                log_msg = _("Object changed while syncing: {object_id}", log=True)[1]
                                log_msg = log_msg.format(object_id=object_id)
                                self.logger.warning(log_msg)
                                self.sync_cache.delete(object_id)
                                cache_checksums.pop(object_id, None)
                                # Make sure we try again. The checksum
                                # of the remote list stays as it is:
                                # the re-check below asks whether the
                                # peer moved on since we got that list,
                                # and it can only answer that if it
                                # still knows what the list said.
                                changed_object = True
                                continue
                        # Check for object checksum.
                        if "CHECKSUM" not in new_object_config:
                            log_msg = _("Object misses checksum: {object_id}", log=True)[1]
                            log_msg = log_msg.format(object_id=object_id)
                            self.logger.warning(log_msg)
                            continue
                        # Merge remote/local object config.
                        for attribute in new_object_config:
                            value = new_object_config[attribute]
                            if value == "USE_LOCAL":
                                local_value = object_config[attribute]
                                new_object_config[attribute] = local_value
                        # Set last used.
                        try:
                            last_used = response['last_used']
                        except KeyError:
                            pass
                        else:
                            try:
                                x_uuid = new_object_config['UUID']
                            except KeyError:
                                pass
                            else:
                                x_oid = oid.get(object_id)
                                backend.set_last_used(object_id=x_oid,
                                                    uuid=x_uuid,
                                                    timestamp=last_used,
                                                    cluster=False)

                        # Update object in sync dict.
                        self.sync_cache[object_id] = new_object_config
                        cache_checksums[object_id] = new_checksum
                        received_objects += 1
                        #log_msg = _("Received object: {object_id}", log=True)[1]
                        #log_msg = log_msg.format(object_id=object_id)
                        #self.logger.debug(log_msg)

            if received_objects > 0:
                log_msg = _("Received {received_objects} objects from peer.", log=True)[1]
                log_msg = log_msg.format(received_objects=received_objects)
                self.logger.info(log_msg)
                received_objects = 0

            # We only need to do a re-check with the master node if there was an
            # error receiving an object (remote_sync_list_checksum=None) or if the re-
            # check is mandatory (default).
            do_recheck = True
            if ignore_changed_objects:
                if remote_sync_list_checksum:
                    do_recheck = False
            if not changed_object:
                do_recheck = False

            if not do_recheck:
                if ignore_changed_objects:
                    log_msg = _("Not re-checking sync status with master node (--ignore-changed-objects).", log=True)[1]
                    self.logger.info(log_msg)
                sync_success = True
                break

            # Do re-check with master node.
            old_remote_sync_list_checksum = remote_sync_list_checksum
            try:
                log_msg = _("Rechecking sync state with peer.", log=True)[1]
                self.logger.info(log_msg)
                sync_list_response = self.get_remote_sync_list(realm=realm,
                                                            site=site,
                                                            sync_params=sync_params)
            except PermissionDenied:
                # Pass on exception to calling method.
                raise
            except SyncDisabled:
                # Pass on exception to calling method.
                raise
            except UnknownObject:
                # Skip unknown sites.
                return True
            except Exception as e:
                log_msg = _("Error getting remote sync list: {e}", log=True)[1]
                log_msg = log_msg.format(e=e)
                self.logger.critical(log_msg)
                config.raise_exception()
                return False
            # Get sync parameters from response.
            sync_params = sync_list_response['sync_params']
            skip_list = sync_params['skip_list']
            skip_admin = sync_params['skip_admin']
            skip_users = sync_params['skip_users']
            sync_object_types = sync_params['object_types']
            remote_sync_list_checksum = sync_list_response['sync_list_checksum']
            remote_sync_list = sync_list_response['sync_list']
            # Set sync parameters to cache.
            self.sync_cache.sync_parameters = sync_params

            if old_remote_sync_list_checksum == remote_sync_list_checksum:
                log_msg = _("Local sync cache up-to-date with peer: {remote_sync_list_checksum}", log=True)[1]
                log_msg = log_msg.format(remote_sync_list_checksum=remote_sync_list_checksum)
                self.logger.info(log_msg)
                sync_success = True
                break

        # The remote list may have moved on since we wrote it above.
        # Written again whenever there is a cache to describe, not only
        # when the run went through: a run that gives up leaves its
        # objects for the next one.
        if sync_success or len(self.sync_cache) > 0:
            self.sync_cache.local_sync_list = local_sync_list
            self.sync_cache.remote_sync_list = remote_sync_list

        # If we got a good sync state merge changes from sync cache.
        merge_success = False
        if sync_success:
            # Merge sync cache.
            merge_success = self.merge_sync_cache(realm, site,
                            sync_older_objects=sync_older_objects,
                            skip_object_deletion=skip_object_deletion)
        else:
            if not skip_object_deletion:
                self.remove_deleted_objects(realm, site, local_sync_list,
                                            remote_sync_list, sync_params)
        # Count objects.
        synced_objects_count = len(self.synced_objects) + len(self.removed_objects)
        failed_objects_count = len(self.failed_objects)

        if sync_success:
            new_local_checksum = local_sync_list_checksum
            if synced_objects_count > 0 or failed_objects_count > 0:
                if failed_objects_count == 0:
                    # Only a merge that got everything in lets us throw
                    # the cache away. What did not make it stays, and
                    # the next run picks it up -- a daemon restart in
                    # between does not cost the objects.
                    if merge_success:
                        self.sync_cache.clear()
                    log_msg = _("Sync finished successful. Synchronized {synced_objects_count} objects.", log=True)[1]
                    log_msg = log_msg.format(synced_objects_count=synced_objects_count)
                    self.logger.info(log_msg)
                else:
                    log_msg = _("Sync finished with errors. Synchronized {synced_objects_count} objects, {failed_objects_count} failed.", log=True)[1]
                    log_msg = log_msg.format(synced_objects_count=synced_objects_count, failed_objects_count=failed_objects_count)
                    self.logger.critical(log_msg)
        else:
            if local_sync_list_checksum == remote_sync_list_checksum:
                log_msg = _("Remote config checksum matches local. No sync needed: {realm}/{site}: {local_sync_list_checksum}", log=True)[1]
                log_msg = log_msg.format(realm=realm, site=site, local_sync_list_checksum=local_sync_list_checksum)
                self.logger.info(log_msg)
                new_local_checksum = local_sync_list_checksum
                sync_success = True
                exit_status = None
            else:
                log_msg = _("Unable to get consistent sync state with peer after {try_count} tries.", log=True)[1]
                log_msg = log_msg.format(try_count=try_count)
                self.logger.warning(log_msg)
                new_local_checksum = local_sync_list_checksum
                exit_status = False

        # Only after a run that got through, and only if nothing was
        # left behind: a list that is missing objects would make every
        # one of them look like an orphan.
        if remove_orphan_objects:
            if sync_success and failed_objects_count == 0:
                self.remove_orphan_objects(realm, site,
                                        sync_params, remote_sync_list)
            else:
                log_msg = _("Not removing orphan objects: sync did not finish.", log=True)[1]
                self.logger.warning(log_msg)

        # Update our sync status on peer node.
        try:
            self.send_sync_list_checksum(realm=realm,
                                        site=site,
                                        sync_params=sync_params,
                                        checksum=new_local_checksum)
        except PermissionDenied:
            # Pass on exception to calling method.
            raise
        except SyncDisabled:
            # Pass on exception to calling method.
            raise
        except Exception as e:
            log_msg = _("Error sending sync list to peer: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            self.logger.critical(log_msg)
            config.raise_exception()
            return False

        return exit_status

    def merge_sync_cache(self, realm, site,
        sync_older_objects=False, skip_object_deletion=True):
        """ Merge sync cache.

        True only if every object that was meant to go in went in. The
        caller throws the cache away on that answer and on no other,
        so an object a worker lost is still there on the next run.
        """
        add_list = {}
        add_order = list(config.object_add_order)
        own_realm, own_site = get_own_realm_site()
        # On hosts realm/sites are synced by HostDaemon().sync_sites().
        if config.host_data['type'] == "host":
            add_order.remove("realm")
            add_order.remove("site")

        # Get sync lists from cache.
        local_sync_list = self.sync_cache.local_sync_list
        remote_sync_list = self.sync_cache.remote_sync_list
        # Missing remote sync list means incomplete sync cache.
        if not remote_sync_list:
            return False

        # Get sync object types.
        sync_params = self.sync_cache.sync_parameters
        valid_object_types = sync_params['valid_object_types']

        # Add empty list to add_list dict for each object type.
        for i in add_order: add_list[i] = []

        log_msg = _("Started merging of sync cache...", log=True)[1]
        self.logger.info(log_msg)

        # We have to remove deleted objects before syncing new/changed objects
        # because we need e.g. the token <> group relationship to update e.g.
        # memberUid attributes of groups.
        if not skip_object_deletion:
            self.remove_deleted_objects(realm, site, local_sync_list,
                                        remote_sync_list, sync_params)

        # Build list with objects to add or update grouped by object type.
        object_count = 0
        for x in remote_sync_list:
            remote_checksum = remote_sync_list[x]
            # Try to get local checksum.
            try:
                local_checksum = local_sync_list[x]
            except Exception:
                local_checksum = None

            # Increase progress.
            self.update_sync_progress(realm=realm,
                                    site=site,
                                    sync_type="objects")

            # If checksums are the same no need to update the object.
            if remote_checksum == local_checksum:
                continue

            # Get object infos.
            object_id = oid.get(object_id=x)
            object_type = object_id.object_type

            # On hosts we should never get a realm or site object here. They are
            # synced by HostDaemon().sync_sites().
            if config.host_data['type'] == "host":
                if object_type == "realm" or object_type == "site":
                    log_msg = _("Peer sent us forbidden {object_type} object: {object_id}", log=True)[1]
                    log_msg = log_msg.format(object_type=object_type, object_id=object_id)
                    self.logger.critical(log_msg)
                    continue

            # Add object to add list.
            add_list[object_type].append(object_id)
            object_count += 1

        def log_progress(x_oid, status, object_counter, object_count):
            if config.debug_level("sync") > 0:
                if status == "added":
                    log_msg = _("Added object ({object_counter}/{object_count}): {x_oid}", log=True)[1]
                    log_msg = log_msg.format(object_counter=object_counter, object_count=object_count, x_oid=x_oid)
                else:
                    log_msg = _("Updated object ({object_counter}/{object_count}): {x_oid}", log=True)[1]
                    log_msg = log_msg.format(object_counter=object_counter, object_count=object_count, x_oid=x_oid)
                self.logger.info(log_msg)
            else:
                print_processed_msg = False
                x_count = object_counter / 10
                if not x_count % 1:
                    print_processed_msg = True
                if object_counter == object_count:
                    print_processed_msg = True
                if print_processed_msg:
                    log_msg = _("Processed {object_counter}/{object_count} objects.", log=True)[1]
                    log_msg = log_msg.format(object_counter=object_counter, object_count=object_count)
                    self.logger.info(log_msg)

        # Merge all updates.
        object_counter = 0
        update_realm_ca_data = False
        #procs = int(os.cpu_count() / 2)
        procs = os.cpu_count()

        # Spawn worker pool exactly once. Workers loop on
        # work_queue.recv() and exit on a {"stop": True} sentinel.
        # Keeping a persistent pool avoids the per-object fork cost
        # of the original implementation.
        #
        # We use OTPme's MessageQueue (POSIX IPC mqueue, kernel-
        # managed). No Python feeder thread, no manager process,
        # signal-aware recv (raises ExitOnSignal on EINTR). Switched
        # from SyncManager().Queue() because that caused unbounded
        # worker RSS growth — likely glibc heap fragmentation from
        # the many small allocations per RPC roundtrip.
        #
        # POSIX mqueue messages are JSON, capped at 8KB and a 10-
        # message buffer by default. To stay well below that limit
        # we only ship the object's full_oid string; workers read
        # the actual object_config from the on-disk sync cache (via
        # SyncCache.read_object() which does NOT populate the
        # in-memory _cache).
        from otpme.lib import stuff as _stuff_mod
        from otpme.lib.multiprocessing import MessageQueue
        queue_id = _stuff_mod.gen_uuid()
        self.mass_add_work_queue = MessageQueue(name="sync_work",
                                                identifier=queue_id)
        self.mass_add_result_queue = MessageQueue(name="sync_result",
                                                identifier=queue_id)
        self.mass_add_workers = []
        for i in range(procs):
            w = multiprocessing.start_process(
                                name=f"sync_worker_{i}",
                                target=self._process_object_worker_loop,
                                hard_exit=True,
                                target_args=(self.mass_add_work_queue,
                                            self.mass_add_result_queue,
                                            realm, site,
                                            own_realm, own_site,
                                            sync_older_objects),
                                daemon=True,
                                start=True)
            self.mass_add_workers.append(w)

        pushed = 0
        results_seen = 0
        # Objects that were meant to go in and did not, either because
        # a worker could not process them or because it died holding
        # one. What the cache keeps hangs on this.
        merge_failures = 0

        def _drain_results(timeout=0):
            """Pull as many completed results as available; update
            progress and the shared `results_seen` counter."""
            nonlocal object_counter, results_seen, merge_failures
            drained = 0
            while True:
                # First call uses the requested timeout; subsequent
                # calls use timeout=0 (non-blocking) to drain the
                # rest of the queue without blocking.
                t = timeout if drained == 0 else 0
                try:
                    msg = self.mass_add_result_queue.recv(timeout=t)
                except TimeoutReached:
                    break
                except (QueueClosed, ExitOnSignal):
                    break
                if msg is None:
                    break
                drained += 1
                results_seen += 1
                x_oid_str = msg.get("oid")
                status = msg.get("status")
                try:
                    x_oid = oid.get(object_id=x_oid_str) if x_oid_str else None
                except Exception:
                    x_oid = x_oid_str
                if status in ("added", "updated"):
                    object_counter += 1
                    log_progress(x_oid, status, object_counter, object_count)
                elif status == "skipped":
                    pass
                else:
                    merge_failures += 1
                    log_msg = _("Failed to process object: {x_oid}", log=True)[1]
                    log_msg = log_msg.format(x_oid=x_oid)
                    self.logger.warning(log_msg)
            return drained

        def _wait_until_drained(target_pushed):
            """Block until results_seen catches up to target_pushed, or
            until what is missing cannot arrive any more.

            A worker takes one item at a time, so one that dies takes at
            most that one with it and no result for it is ever sent.
            Waiting for all of them to die before giving up means
            waiting for ever while the others sit idle: a single worker
            killed for memory used to stop a sync here silently, for
            hours, mid-run.

            So the dead ones are counted. Once they account for
            everything still outstanding, and nothing has arrived for a
            while, nothing more is coming. The while is what keeps a
            worker busy with a large object from being given up on.
            """
            nonlocal merge_failures
            # Ten seconds of no result at all, at 0.5s a look.
            max_quiet_rounds = 20
            quiet_rounds = 0
            while results_seen < target_pushed:
                if _drain_results(timeout=0.5) > 0:
                    quiet_rounds = 0
                    continue
                quiet_rounds += 1
                alive = sum(1 for w in self.mass_add_workers
                            if w.is_alive())
                dead = len(self.mass_add_workers) - alive
                outstanding = target_pushed - results_seen
                if alive > 0:
                    if dead < outstanding:
                        continue
                    if quiet_rounds < max_quiet_rounds:
                        continue
                _drain_results(timeout=0)
                lost = target_pushed - results_seen
                if lost > 0:
                    merge_failures += lost
                    log_msg = _("Lost {n} sync object(s): {dead} worker(s) exited unexpectedly.", log=True)[1]
                    log_msg = log_msg.format(n=lost, dead=dead)
                    self.logger.critical(log_msg)
                return False
            return True

        # Push items in add_order, holding a barrier whenever the
        # object_type changes — same behaviour as the original code,
        # which guaranteed e.g. all units finish before any users
        # start so that parent-references always exist before
        # children depend on them.
        prev_object_type = None
        merge_aborted = False
        try:
            for object_type in add_order:
                # Get object list.
                try:
                    object_list = sorted(add_list[object_type])
                except KeyError:
                    object_list = []
                # Skip object types not in list.
                if not object_list:
                    continue
                if not object_type in valid_object_types:
                    log_msg = _("Got object type to sync that is not known for this host type. This is most likley a bug: {object_type}", log=True)[1]
                    log_msg = log_msg.format(object_type=object_type)
                    self.logger.critical(log_msg)
                    continue
                # Barrier: drain previous object_type completely
                # before pushing the next type.
                if prev_object_type is not None and object_type != prev_object_type:
                    if not _wait_until_drained(pushed):
                        # The types still to come are never pushed.
                        merge_aborted = True
                        break
                prev_object_type = object_type
                # Add objects to progress calculation.
                self.update_sync_progress(realm=realm,
                                        site=site,
                                        sync_type="objects",
                                        object_count=len(object_list))
                x_add_order = {}
                for x_oid in object_list:
                    x_path_len = len(x_oid.path.split("/"))
                    x_add_order[x_oid] = {}
                    x_add_order[x_oid]['path_len'] = x_path_len

                x_sort = lambda x: x_add_order[x]['path_len']
                x_add_order_sorted = sorted(x_add_order, key=x_sort)
                prev_path_len = None
                for object_id in x_add_order_sorted:
                    # Barrier: one level of the tree done before the next
                    # starts. Sorted is not enough, the workers run side
                    # by side: one still wrote a new unit while another
                    # took the unit below it and found no parent ("missing
                    # parent object") -- what a unit move makes, a whole
                    # tree of new units at once.
                    path_len = x_add_order[object_id]['path_len']
                    if prev_path_len is not None and path_len != prev_path_len:
                        if not _wait_until_drained(pushed):
                            merge_aborted = True
                            break
                    prev_path_len = path_len
                    # Increase progress.
                    self.update_sync_progress(realm=realm,
                                            site=site,
                                            sync_type="objects")
                    # Skip object_ids the sync_cache doesn't know
                    # about. Use the membership check (no disk I/O,
                    # no caching) instead of fetching the config in
                    # the parent — workers read the actual config
                    # from disk via SyncCache.read_object().
                    if object_id not in self.sync_cache:
                        continue

                    self.mass_add_work_queue.send({"oid": object_id.full_oid},
                                                timeout=60)
                    pushed += 1
                    # Opportunistically drain so the result queue
                    # doesn't grow without bound.
                    _drain_results(timeout=0)

                    if object_id.object_type == "ca":
                        update_realm_ca_data = True
                # The levels still to come are never pushed, nor are
                # the types after them.
                if merge_aborted:
                    break

            # All work queued — wait for the rest to finish.
            if not _wait_until_drained(pushed):
                merge_aborted = True
        finally:
            # Send stop sentinels and wait for workers to exit.
            # NB: don't name the loop var '_' — that would shadow the
            # gettext _() global.
            if self.mass_add_work_queue is not None:
                for _w in self.mass_add_workers:
                    try:
                        self.mass_add_work_queue.send({"stop": True},
                                                    timeout=5)
                    except Exception:
                        pass
            for w in self.mass_add_workers:
                w.join(timeout=10)
                if w.is_alive():
                    w.terminate()
                    w.join(timeout=5)
            # Close + unlink the kernel queues.
            for q in (self.mass_add_work_queue, self.mass_add_result_queue):
                if q is None:
                    continue
                try:
                    q.close()
                except Exception:
                    pass
                try:
                    q.unlink()
                except Exception:
                    pass
            self.mass_add_workers = []
            self.mass_add_work_queue = None
            self.mass_add_result_queue = None

        # Update realm CA data if we received a changed CA.
        if update_realm_ca_data:
            if config.host_data['type'] == "node":
                if not config.realm_master_node:
                    update_realm_ca_data = False
        # It writes the realm, which is refused in maintenance; every
        # sync tried again. "otpme-site upgrade" does it when the site
        # leaves the maintenance, see Site.upgrade_object_configs().
        if update_realm_ca_data and maintenance.is_active():
            log_msg = _("Site is in maintenance, realm CA data is updated after it.", log=True)[1]
            self.logger.info(log_msg)
            update_realm_ca_data = False
        if update_realm_ca_data:
            log_msg = _("Updating realm CA data...", log=True)[1]
            self.logger.info(log_msg)
            realm = backend.get_object(uuid=config.realm_uuid)
            realm.update_ca_data(force=True, verify_acls=False)

        if merge_aborted or merge_failures > 0:
            log_msg = _("Sync cache not fully merged: {merge_failures} object(s) left for the next run.", log=True)[1]
            log_msg = log_msg.format(merge_failures=merge_failures)
            self.logger.warning(log_msg)
            return False
        return True

    def _process_object_worker_loop(self, work_queue, result_queue,
        realm, site, own_realm, own_site, sync_older_objects):
        """ Long-lived worker: receive {"oid": oid_str} messages from
        work_queue, look up the on-disk sync-cache config, run
        _process_one_object, send {"oid": oid_str, "status": status}
        back on result_queue. Exits cleanly when a {"stop": True}
        sentinel is received.

        Every iteration is wrapped in a broad try/except so any
        failure still produces ONE result on the queue. Without
        that, the parent's _wait_until_drained() would otherwise
        hang waiting for a result that's never coming.

        It also ends when the process that started it is gone. The
        stop sentinel only arrives if the parent got as far as sending
        it, and a daemon that is stopped leaves through os._exit(),
        which does not stop its daemon children either. A worker left
        behind sits in recv() waiting for work nobody will send. """
        import gc
        from otpme.lib import cache as _cache_mod
        from otpme.lib import backend as _backend_mod

        parent_pid = os.getppid()

        proctitle = setproctitle.getproctitle()
        proctitle = f"{proctitle}: Sync worker"
        setproctitle.setproctitle(proctitle)

        # Per-process atfork: set up DB connections, log locks, etc.
        # Done ONCE per worker, not per task.
        multiprocessing.atfork()

        self.logger = config.setup_logger(existing_logger=self.logger)

        # The signal handler used to call os._exit(1), which could
        # leave shared state corrupt if it fired mid-IPC. With
        # POSIX mqueue the recv() syscall returns ExitOnSignal on
        # EINTR, so we just need a flag-setting handler and an
        # ExitOnSignal-aware loop.
        # The signal is remembered whatever else is going on, and acted
        # on further down, once no transaction is open. Deciding that
        # in the handler loses the signal instead of postponing it: no
        # second one is sent, and the loop has nothing else to look at,
        # so a worker that took a SIGTERM while writing ignored every
        # one after it and outlived the daemon it belonged to.
        stop_flag = [False]
        def signal_handler(_signal, frame):
            stop_flag[0] = True
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)

        # Periodic worker-local cleanup: long-lived workers accumulate
        # state in unbounded module-level dicts (instance_cache_read_times)
        # and per-process LRU caches (process_cache). Flushing these
        # every N items keeps RSS bounded.
        clean_every = 100
        processed_since_clean = 0

        try:
            while True:
                # Between two objects, so a write that was running when
                # the signal came has finished. The check is what the
                # handler used to do, in the one place where waiting
                # costs nothing.
                if stop_flag[0] and not config.active_transactions:
                    return
                if os.getppid() != parent_pid:
                    log_msg = _("Sync worker ending: the process that started it is gone.", log=True)[1]
                    self.logger.warning(log_msg)
                    return
                try:
                    msg = work_queue.recv(timeout=1)
                except TimeoutReached:
                    continue
                except (QueueClosed, ExitOnSignal):
                    return
                if msg is None:
                    continue
                if msg.get("stop"):
                    return
                oid_str = msg.get("oid")
                try:
                    object_id = oid.get(object_id=oid_str)
                except Exception as e:
                    log_msg = _("Sync worker received bad oid: {oid}: {e}", log=True)[1]
                    log_msg = log_msg.format(oid=oid_str, e=e)
                    self.logger.critical(log_msg)
                    try:
                        result_queue.send({"oid": oid_str, "status": "failed"},
                                        timeout=5)
                    except Exception:
                        pass
                    continue
                # Read object_config from the on-disk sync cache.
                # SyncCache.read_object() does NOT populate the
                # in-memory _cache, so per-worker memory stays flat.
                try:
                    object_config = self.sync_cache.read_object(object_id)
                except Exception as e:
                    log_msg = _("Failed to read sync cache config: {object_id}: {e}", log=True)[1]
                    log_msg = log_msg.format(object_id=object_id, e=e)
                    self.logger.critical(log_msg)
                    object_config = None
                if not object_config:
                    try:
                        result_queue.send({"oid": oid_str, "status": "skipped"},
                                        timeout=5)
                    except Exception:
                        pass
                    continue
                try:
                    status = self._process_one_object(object_id,
                                                    object_config,
                                                    realm, site,
                                                    own_realm, own_site,
                                                    sync_older_objects)
                except Exception as e:
                    log_msg = _("Unhandled error in sync worker: {object_id}: {e}", log=True)[1]
                    log_msg = log_msg.format(object_id=object_id, e=e)
                    self.logger.critical(log_msg)
                    status = "failed"
                try:
                    result_queue.send({"oid": oid_str, "status": status},
                                    timeout=5)
                except Exception:
                    pass
                processed_since_clean += 1
                if processed_since_clean >= clean_every:
                    try:
                        _backend_mod.instance_cache_read_times.clear()
                        _cache_mod.clear(cache_type=_cache_mod.PROCESS_CACHE,
                                        keep_modified=True,
                                        quiet=True)
                    except Exception:
                        pass
                    gc.collect()
                    processed_since_clean = 0
        finally:
            multiprocessing.cleanup()

    def _process_one_object(self, object_id, object_config, realm, site,
        own_realm, own_site, sync_older_objects):
        """ Process one sync object. Returns one of: "added",
        "updated", "skipped", "failed". """
        # Make sure parent object exists on our site.
        if object_id.object_type in config.tree_object_types:
            try:
                parent_object_uuid = object_config.pop('SYNC_PARENT_OBJECT_UUID')
            except Exception as e:
                log_msg = _("Failed to get parent object UUID: {object_id}: {e}", log=True)[1]
                log_msg = log_msg.format(object_id=object_id, e=e)
                self.logger.critical(log_msg)
                return "failed"
            parent_object = backend.get_object(uuid=parent_object_uuid)
            if not parent_object:
                log_msg = _("Unable to sync object with missing parent object: {object_id}: {parent_object_uuid}", log=True)[1]
                log_msg = log_msg.format(object_id=object_id, parent_object_uuid=parent_object_uuid)
                self.logger.warning(log_msg)
                return "failed"

        # Load instance.
        try:
            new_object = backend.get_instance_from_oid(object_id,
                                                    object_config)
        except Exception as e:
            self.failed_objects.append(object_id)
            log_msg = _("Failed to load new object: {object_id}: {e}", log=True)[1]
            log_msg = log_msg.format(object_id=object_id, e=e)
            self.logger.critical(log_msg)
            return "failed"

        if object_id.object_type == "user":
            user_site = object_id.site
            if user_site != own_site:
                # Prevent sync of users that exist on our site.
                user_name = object_id.name
                local_oid = oid.get(object_type="user",
                                    realm=own_realm,
                                    site=own_site,
                                    name=user_name)
                if not new_object.template_object:
                    if backend.object_exists(local_oid):
                        self.blacklisted_users.append(user_name)
                        log_msg = _("User already exists on our site: {object_id}", log=True)[1]
                        log_msg = log_msg.format(object_id=object_id)
                        self.logger.warning(log_msg)
                        return "failed"
                # Prevent sync of user with duplicate uidNumber.
                found_duplicate = False
                user_uidnumber = new_object.get_attribute("uidNumber")
                for x_uidnumber in user_uidnumber:
                    result = backend.search(object_type="user",
                                            attribute="ldif:uidNumber",
                                            value=x_uidnumber,
                                            return_type="oid")
                    if not result:
                        continue
                    x_oid = result[0]
                    if x_oid == new_object.oid:
                        continue
                    log_msg = _("Cannot sync user with duplicate uidNumber: {x_uidnumber}: {new_object} <> {x_oid}", log=True)[1]
                    log_msg = log_msg.format(x_uidnumber=x_uidnumber, new_object=new_object, x_oid=x_oid)
                    found_duplicate = True
                    break
                if found_duplicate:
                    self.logger.warning(log_msg)
                    return "failed"

        if object_id.object_type == "group":
            group_site = object_id.site
            if group_site != own_site:
                # Prevent sync of groups that exist on our site.
                group_name = object_id.name
                local_oid = oid.get(object_type="group",
                                    realm=own_realm,
                                    site=own_site,
                                    name=group_name)
                if not new_object.template_object:
                    if backend.object_exists(local_oid):
                        log_msg = _("Group already exists on our site: {object_id}", log=True)[1]
                        log_msg = log_msg.format(object_id=object_id)
                        self.logger.warning(log_msg)
                        return "failed"
                # Prevent sync of group with duplicate gidNumber.
                found_duplicate = False
                group_gidnumber = new_object.get_attribute("gidNumber")
                for x_gidnumber in group_gidnumber:
                    result = backend.search(object_type="group",
                                            attribute="ldif:gidNumber",
                                            value=x_gidnumber,
                                            return_type="oid")
                    if not result:
                        continue
                    x_oid = result[0]
                    if x_oid == new_object.oid:
                        continue
                    log_msg = _("Cannot sync group with duplicate gidNumber: {x_gidnumber}: {new_object} <> {x_oid}", log=True)[1]
                    log_msg = log_msg.format(x_gidnumber=x_gidnumber, new_object=new_object, x_oid=x_oid)
                    found_duplicate = True
                    break
                if found_duplicate:
                    self.logger.warning(log_msg)
                    return "failed"

        if object_id.object_type == "token":
            # Skip blacklisted user tokens.
            user_name = object_id.rel_path.split("/")[0]
            if user_name in self.blacklisted_users:
                return "skipped"
            # Make sure we update LDIF/nsscache.
            self.update_nsscache(new_object)

        # Make sure the object is valid.
        site_oid = oid.get(object_type="site", realm=realm, name=site)
        try:
            validate_received_object(site_oid, new_object)
        except Exception as e:
            self.failed_objects.append(object_id)
            log_msg = _("Received invalid object: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            self.logger.critical(log_msg)
            return "failed"

        # We must prevent syncing of duplicate UUIDs between sites.
        # Within a normal sync the UUID may already exist at the same
        # site (e.g. a object rename) but should never exist on a
        # different site because this may be used to do some privilege
        # escalation (e.g. add a token with the same UUID as the realm
        # admin token).
        #
        # What we have of it is asked of the index and the object file,
        # and not loaded: the copy here may name a unit that the sync
        # replaced already (a unit moved away and back while this node
        # was disabled), and loading it says so as a warning -- for an
        # object that is about to be written anew, which is no error.
        current_uuid_oid = backend.get_oid(new_object.uuid, instance=True)
        current_uuid_config = None
        if current_uuid_oid:
            current_uuid_config = backend.read_config(current_uuid_oid,
                                                    decrypt=False)
        if not current_uuid_config:
            current_uuid_oid = None
        # Check if the object is from an other site.
        if current_uuid_oid:
            if current_uuid_config.get('SITE') != new_object.site_uuid:
                log_msg = _("Ignoring duplicate UUID: {new_object_uuid}: {current_uuid_object} <> {object_id}", log=True)[1]
                log_msg = log_msg.format(new_object_uuid=new_object.uuid, current_uuid_object=current_uuid_oid, object_id=object_id)
                self.logger.warning(log_msg)
                return "failed"

        # Skip new object that is older than the current one.
        if current_uuid_oid:
            if config.host_data['type'] == "node":
                # Allow older object if its the own node. This is required
                # because clusterd en-/disables the own node object.
                if not sync_older_objects:
                    if realm == own_realm and site == own_site:
                        if new_object.uuid != config.uuid:
                            current_last_modified = current_uuid_config.get('LAST_MODIFIED') or 0
                            if float(current_last_modified) > float(new_object.last_modified or 0):
                                log_msg = _("Ignoring older object from peer: {object_id}", log=True)[1]
                                log_msg = log_msg.format(object_id=object_id)
                                self.logger.warning(log_msg)
                                return "failed"

        # Removed old object with different OID (e.g. object was
        # moved).
        if current_uuid_oid:
            if new_object.oid.full_oid != current_uuid_oid.full_oid:
                # Make sure we update LDIF/nsscache. A token has no unit,
                # so loading it says nothing about one.
                if new_object.type == "token":
                    current_token = backend.get_object(uuid=new_object.uuid)
                    if current_token:
                        self.update_nsscache(current_token)
                # Delete old object.
                backend.delete_object(current_uuid_oid)

        # Make sure we update LDIF/nsscache for the token that is here
        # now. Only tokens are loaded for that: what sits at this OID may
        # be another object of the same name that is replaced now -- a
        # unit moved away and back while this node was disabled leaves
        # the old units below with an old parent that the new one at its
        # OID has replaced, and they cannot be loaded any more.
        if object_id.object_type == "token":
            try:
                current_oid_object = backend.get_object(object_id)
            except Exception as e:
                current_oid_object = None
                log_msg = _("Unable to load the object to be replaced: {object_id}: {e}", log=True)[1]
                log_msg = log_msg.format(object_id=object_id, e=e)
                self.logger.warning(log_msg)
            if current_oid_object:
                self.update_nsscache(current_oid_object)

        # Write object to backend.
        cluster = False
        if self.host_type == "node":
            if realm == own_realm:
                if site == own_site:
                    if config.master_node:
                        cluster = True
        try:
            # What the peer has, handed on to our nodes: not a change
            # of ours, so written in maintenance as well.
            with maintenance.override():
                backend.write_config(object_id,
                                instance=new_object,
                                full_data_update=True,
                                full_index_update=True,
                                full_ldif_update=True,
                                full_acl_update=True,
                                cluster=cluster)
            self.synced_objects.append(object_id.read_oid)
        except Exception as e:
            self.failed_objects.append(object_id)
            log_msg = _("Error writing object {object_id} to backend: {e}", log=True)[1]
            log_msg = log_msg.format(object_id=object_id, e=e)
            self.logger.critical(log_msg)
            config.raise_exception()

        # Host keys are not written down here. A sync only fetches what
        # changed, so this is reached by some hosts and not by others --
        # see note_host_keys(), which walks all of them once the sync is
        # through.

        # Update signers cache.
        if new_object.type == "user":
            if new_object.sign_public_key:
                try:
                    sign_public_key = sign_key_cache.get_cache(object_id)
                except Exception as e:
                    log_msg = _("Unable to read signer cache: {object_id}: {e}", log=True)[1]
                    log_msg = log_msg.format(object_id=object_id, e=e)
                    self.logger.critical(log_msg)
                    sign_public_key = None
                if new_object.sign_public_key != sign_public_key:
                    try:
                        sign_key_cache.add_cache(object_id, new_object.sign_public_key)
                    except Exception as e:
                        log_msg = _("Unable to add signer cache: {object_id}: {e}", log=True)[1]
                        log_msg = log_msg.format(object_id=object_id, e=e)
                        self.logger.critical(log_msg)
            else:
                try:
                    sign_public_key = sign_key_cache.get_cache(object_id)
                except Exception as e:
                    log_msg = _("Unable to read signer cache: {object_id}: {e}", log=True)[1]
                    log_msg = log_msg.format(object_id=object_id, e=e)
                    self.logger.critical(log_msg)
                    sign_public_key = None
                if sign_public_key:
                    try:
                        sign_key_cache.del_cache(object_id)
                    except Exception as e:
                        log_msg = _("Unable to add signer cache: {object_id}: {e}", log=True)[1]
                        log_msg = log_msg.format(object_id=object_id, e=e)
                        self.logger.critical(log_msg)
        if current_uuid_oid is None:
            return "added"
        return "updated"


    def remove_deleted_objects(self, realm, site, local_sync_list,
        remote_sync_list, sync_params):
        """ Remove deleted objects. """
        log_msg = _("Checking for deleted objects...", log=True)[1]
        self.logger.info(log_msg)
        del_list = {}
        del_count = 0
        del_order = list(config.object_add_order)
        own_realm, own_site = get_own_realm_site()
        # Realm/sites are synced by HostDaemon().sync_sites().
        del_order.remove("realm")
        del_order.remove("site")
        del_order = list(del_order)
        del_order.reverse()
        valid_object_types = sync_params['valid_object_types']
        # Add empty list to del_list dict for each object type.
        for i in del_order: del_list[i] = []
        # Build list with objects to remove grouped by object type.
        for x in local_sync_list:
            # Check if the objects is present in remote sync list.
            try:
                remote_sync_list[x]
            except Exception:
                x_oid = oid.get(object_id=x)
                # Add remote missing objects to del list.
                object_type = x_oid.object_type
                del_list[object_type].append(x_oid)
                del_count += 1

        # Remove deleted objects.
        del_counter = 0
        for object_type in del_order:
            # Get object list.
            try:
                object_list = del_list[object_type]
            except Exception:
                object_list = []
            # Skip object types not in list.
            if not object_list:
                continue
            if not object_type in valid_object_types:
                log_msg = _("Got object type to sync that is not known for this host type. This is most likley a bug: {object_type}", log=True)[1]
                log_msg = log_msg.format(object_type=object_type)
                self.logger.critical(log_msg)
                continue
            # Add objects to progress calculation.
            self.update_sync_progress(realm=realm,
                                    site=site,
                                    sync_type="objects",
                                    object_count=len(object_list))

            x_del_order = {}
            for x_oid in object_list:
                x_path_len = len(x_oid.path.split("/"))
                x_del_order[x_oid] = {}
                x_del_order[x_oid]['path_len'] = x_path_len

            x_sort = lambda x: x_del_order[x]['path_len']
            x_del_order_sorted = sorted(x_del_order, key=x_sort, reverse=True)
            for object_id in x_del_order_sorted:
                del_counter += 1
                # Increase progress.
                self.update_sync_progress(realm=realm,
                                        site=site,
                                        sync_type="objects")
                # Skip updated objects (e.g. user moved from one
                # unit to another).
                if not backend.object_exists(object_id):
                    continue
                # Update signers cache.
                if object_type == "user":
                    sign_key_cache.del_cache(object_id)
                # A host or user that is gone keeps its pin until root
                # removes it with update_host_keys or update_user_keys,
                # see host_key_pins.py.
                # Make sure we update LDIF/nsscache.
                if object_type == "token":
                    x_object = backend.get_object(object_id)
                    if not x_object:
                        continue
                    self.update_nsscache(x_object)
                # Remove object.
                log_msg = _("Removing object ({del_counter}/{del_count}): {object_id}", log=True)[1]
                log_msg = log_msg.format(del_counter=del_counter, del_count=del_count, object_id=object_id)
                self.logger.debug(log_msg)
                cluster = False
                if self.host_type == "node":
                    if realm == own_realm:
                        if site == own_site:
                            if config.master_node:
                                cluster = True
                try:
                    # The peer has it no more, see _process_one_object().
                    with maintenance.override():
                        backend.delete_object(object_id, cluster=cluster)
                except Exception as e:
                    log_msg = _("Failed to delete object: {object_id}: {e}", log=True)[1]
                    log_msg = log_msg.format(object_id=object_id, e=e)
                    self.logger.critical(log_msg)
                    self.removed_objects.append(object_id.read_oid)

    def remove_orphan_objects(self, realm, site, sync_params,
        remote_sync_list):
        """ Remove what this host synced once and does not any more.

        A sync removes what is missing from the list it just compared,
        and that list only mentions the object types the host syncs now.
        A type it no longer syncs is in neither list, so its objects are
        never named and never removed -- they sit there until somebody
        rejoins the host. The same holds for a type the host is given by
        name rather than whole (include_uuids): only the named objects
        are mentioned, so one left over from before stays.

        Asked for by hand, and only after a run that got through: the
        list is what tells an orphan from an object the peer happened
        not to send this time.

        Realms and sites are left alone. hostd syncs those itself, see
        HostDaemon.sync_sites(), and a data revision is the bookkeeping
        of the site it belongs to.
        """
        own_realm, own_site = get_own_realm_site()
        skip_types = ["realm", "site", "data_revision"]
        # Every type the sync system knows about. A node syncs the most
        # of them, so its list is the one that covers all the others.
        known_types = config.get_sync_object_types(host_type="node")
        synced_types = list(sync_params['object_types'])
        try:
            checksum_only_types = list(sync_params['checksum_only_types'])
        except (KeyError, TypeError):
            checksum_only_types = []
        try:
            by_name_types = list(sync_params['include_uuids'])
        except (KeyError, TypeError):
            by_name_types = []
        # A checksum-only type is already covered: the local list holds
        # every object of it, so what the peer left out is removed the
        # ordinary way (see backend.get_sync_list()).
        by_name_types = [x for x in by_name_types
                        if x not in checksum_only_types]

        # Children before parents, like remove_deleted_objects().
        del_order = list(config.object_add_order)
        del_order.reverse()

        removed = 0
        for object_type in del_order:
            if object_type in skip_types:
                continue
            if object_type not in known_types:
                continue
            if object_type in synced_types:
                continue
            keep_oids = None
            if object_type in by_name_types:
                keep_oids = remote_sync_list
            local_oids = backend.search(object_type=object_type,
                                        attribute="uuid",
                                        value="*",
                                        realm=realm,
                                        site=site,
                                        return_type="full_oid")
            orphans = []
            for x_oid in local_oids:
                if keep_oids is not None and x_oid in keep_oids:
                    continue
                orphans.append(oid.get(x_oid))
            if not orphans:
                continue
            x_sort = lambda x: len(x.path.split("/"))
            for object_id in sorted(orphans, key=x_sort, reverse=True):
                if not backend.object_exists(object_id):
                    continue
                if object_type == "user":
                    sign_key_cache.del_cache(object_id)
                if object_type == "token":
                    x_object = backend.get_object(object_id)
                    if x_object:
                        self.update_nsscache(x_object)
                log_msg = _("Removing orphan object: {object_id}", log=True)[1]
                log_msg = log_msg.format(object_id=object_id)
                self.logger.info(log_msg)
                cluster = False
                if self.host_type == "node":
                    if realm == own_realm:
                        if site == own_site:
                            if config.master_node:
                                cluster = True
                try:
                    # Gone on the peer, see _process_one_object().
                    with maintenance.override():
                        backend.delete_object(object_id, cluster=cluster)
                except Exception as e:
                    log_msg = _("Failed to delete orphan object: {object_id}: {e}", log=True)[1]
                    log_msg = log_msg.format(object_id=object_id, e=e)
                    self.logger.critical(log_msg)
                    continue
                removed += 1

        if removed == 0:
            log_msg = _("No orphan objects found: {realm}/{site}", log=True)[1]
            log_msg = log_msg.format(realm=realm, site=site)
        else:
            log_msg = _("Removed {removed} orphan object(s): {realm}/{site}", log=True)[1]
            log_msg = log_msg.format(removed=removed, realm=realm, site=site)
        self.logger.info(log_msg)
        return removed

    def update_nsscache(self, x_object):
        """ Update nsscache of objects. """
        x_groups = x_object.get_groups(return_type="full_oid")
        for full_oid in x_groups:
            full_oid = oid.get(full_oid)
            nsscache.update_object(full_oid, "update")
        x_roles = x_object.get_roles(return_type="full_oid", recursive=True)
        for full_oid in x_roles:
            full_oid = oid.get(full_oid)
            nsscache.update_object(full_oid, "update")

    def get_token_data(self, data_type, local_objects,
        token_oid=None, session_uuid=None, offline=False):
        """ Try to get token data from peer. """
        try_count = 0
        max_tries = 3
        objects = {
                    'new_objects'       : {},
                    'outdated_objects'  : {},
                }

        if data_type == "otp":
            log_name = "used OTP"
        if data_type == "counter":
            log_name = "token counter"

        log_msg = _("Requesting list with {log_name}s from peer: {peer_name}", log=True)[1]
        log_msg = log_msg.format(log_name=log_name, peer_name=self.connection.peer.name)
        self.logger.debug(log_msg)

        if offline:
            command = "sync_offline_token_data"
        else:
            command = "sync_token_data"
        command_args = {
                        'token_oid'         : token_oid,
                        'data_type'         : data_type,
                        'session_uuid'      : session_uuid,
                        'remote_objects'    : local_objects,
                    }
        while try_count < max_tries:
            status, \
            status_code, \
            response, \
            binary_data = self.connection.send(command, command_args)
            if not status:
                if status_code == status_codes.UNKNOWN_OBJECT:
                    raise UnknownObject(response)
                try_count += 1
                log_msg = _("Error receiving list from peer: {response}", log=True)[1]
                log_msg = log_msg.format(response=response)
                self.logger.error(log_msg)
                log_msg = _("Retrying ({try_count}/{max_tries})", log=True)[1]
                log_msg = log_msg.format(try_count=try_count, max_tries=max_tries)
                self.logger.error(log_msg)
                time.sleep(1)
                continue

            for t in response:
                for x in response[t]:
                    x_config = response[t][x]
                    x_oid = oid.get(object_id=x)
                    if t not in objects:
                        objects[t] = {}
                    objects[t][x_oid] = x_config

            log_msg = _("Received {count} objects from peer.", log=True)[1]
            log_msg = log_msg.format(count=len(objects['new_objects']))
            self.logger.debug(log_msg)
            break

        return objects

    def _sync_token_data(self, data_type="otp", offline=False):
        # Acquire sync lock.
        own_realm, own_site = get_own_realm_site()
        lock_id = f"sync_{data_type}:{own_realm}/{own_site}"
        sync_lock = locking.acquire_lock(lock_type=LOCK_TYPE, lock_id=lock_id)
        if offline:
            try:
                result = self.__sync_offline_token_data(data_type=data_type)
            finally:
                sync_lock.release_lock()
        else:
            try:
                result = self.__sync_token_data(data_type=data_type)
            finally:
                sync_lock.release_lock()
        return result

    def __sync_offline_token_data(self, data_type="otp"):
        """ Sync token data (e.g. used OTPs) with peer. """
        from otpme.lib.offline_token import OfflineToken
        exit_status = True
        sync_counter = False
        sync_otps = False

        if data_type == "otp":
            log_name = "used OTP"
            sync_otps = True

        if data_type == "counter":
            log_name = "token counter"
            sync_counter = True

        log_msg = _("Starting sync of offline {log_name}s...", log=True)[1]
        log_msg = log_msg.format(log_name=log_name)
        self.logger.info(log_msg)

        user_uuids = OfflineToken.list_user_uuids()
        if not user_uuids:
            log_msg = _("No offline tokens found.", log=True)[1]
            self.logger.debug(log_msg)
            return True

        for uuid in user_uuids:
            user = backend.get_object(uuid=uuid)
            if not user:
                continue
            if user.realm != self.connection.realm:
                continue
            if user.site != self.connection.site:
                continue
            # Set user we want to read offline tokens for.
            try:
                offline_token = OfflineToken()
                offline_token.set_user(uuid=uuid)
            except UnknownUser:
                log_msg = _("Ignoring offline token of unknown user: {uuid}", log=True)[1]
                log_msg = log_msg.format(uuid=uuid)
                self.logger.info(log_msg)
                continue
            except Exception as e:
                log_msg = _("Error loading offline tokens: {e}", log=True)[1]
                log_msg = log_msg.format(e=e)
                self.logger.critical(log_msg)
                config.raise_exception()
                continue
            # Acquire offline token lock.
            offline_token.lock()
            # Get offline tokens.
            try:
                offline_token.load()
                user_tokens = offline_token.get()
            except Exception as e:
                log_msg = _("Error getting offline tokens: {username}: {e}", log=True)[1]
                log_msg = log_msg.format(username=offline_token.username, e=e)
                self.logger.critical(log_msg)
                # Release offline token lock.
                offline_token.unlock()
                config.raise_exception()
                continue

            # Skip user without offline tokens.
            if not user_tokens:
                offline_token.unlock()
                continue

            # Try to get server session UUID.
            try:
                session_uuid = offline_token.session_uuid
                if not session_uuid:
                    msg = (_("Unable to get server session UUID."))
                    raise OTPmeException(msg)
            except Exception as e:
                log_msg = _("Error getting offline session UUID: {username}: {e}", log=True)[1]
                log_msg = log_msg.format(username=offline_token.username, e=e)
                self.logger.critical(log_msg)
                # Release offline token lock.
                offline_token.unlock()
                continue

            for x in user_tokens:
                token = user_tokens[x]
                if token.pass_type != "otp":
                    continue
                if sync_otps:
                    if not token.sync_offline_otps:
                        continue
                if sync_counter:
                    if not token.sync_offline_token_counter:
                        continue

                if sync_otps:
                    get_method = offline_token._get_used_otps

                if sync_counter:
                    get_method = offline_token._get_token_counter

                # Get list with local objects.
                local_objects = {}
                for x_oid, x_object_config in get_method(token.oid):
                    if x_oid.realm != self.connection.realm:
                        continue
                    if x_oid.site != self.connection.site:
                        continue
                    local_objects[x_oid.read_oid] = dict(x_object_config)

                if not local_objects:
                    continue

                # Try to get list with remote objects that we are missing.
                try:
                    remote_objects = self.get_token_data(data_type=data_type,
                                            token_oid=token.oid.read_oid,
                                            session_uuid=session_uuid,
                                            local_objects=local_objects,
                                            offline=True)
                except UnknownObject:
                    for x_oid, x_object_config in get_method(token.oid):
                        if offline_token.delete_object(x_oid):
                            log_msg = _("Removing outdated object: {x_oid}", log=True)[1]
                            log_msg = log_msg.format(x_oid=x_oid)
                            self.logger.info(log_msg)
                    continue

                # Add remote objects.
                for x_oid in remote_objects['new_objects']:
                    x_config = remote_objects['new_objects'][x_oid]
                    if offline_token.write_config(object_id=x_oid,
                                            object_config=x_config,
                                            encrypt=False):
                        self.synced_objects.append(x_oid.read_oid)

                new_object_count = len(self.synced_objects)
                log_msg = _("Added {count} new {log_name}s: {rel_path}", log=True)[1]
                log_msg = log_msg.format(count=new_object_count, log_name=log_name, rel_path=token.rel_path)
                self.logger.debug(log_msg)

            # Release offline token lock.
            offline_token.unlock()

        all_new_object_count = len(self.synced_objects)
        if all_new_object_count > 0:
            log_msg = _("Successfully synchronized {count} offline {log_name}s.", log=True)[1]
            log_msg = log_msg.format(count=all_new_object_count, log_name=log_name)
            self.logger.info(log_msg)
        else:
            log_msg = _("Local token data up-to-date.", log=True)[1]
            self.logger.info(log_msg)

        return exit_status

    def __sync_token_data(self, data_type="otp"):
        """ Sync token data (e.g. used OTPs) with peer. """
        sync_otps = False
        exit_status = True
        sync_counter = False

        if data_type == "otp":
            log_name = "used OTP"
            sync_otps = True

        if data_type == "counter":
            log_name = "token counter"
            sync_counter = True

        log_msg = _("Starting sync of {log_name}s...", log=True)[1]
        log_msg = log_msg.format(log_name=log_name)
        self.logger.info(log_msg)

        if sync_otps:
            result = backend.search(object_type="used_otp",
                                    attribute="uuid",
                                    value="*",
                                    return_type="instance")
        if sync_counter:
            result = backend.search(object_type="token_counter",
                                    attribute="uuid",
                                    value="*",
                                    return_type="instance")

        # Get list with local objects.
        local_objects = {}
        for x_object in result:
            local_objects[x_object.oid.read_oid] = x_object.object_config.copy()

        # Try to get list with remote objects that we are missing.
        remote_objects = self.get_token_data(data_type=data_type,
                                            local_objects=local_objects)
        # Add remote objects.
        for x_oid in remote_objects['new_objects']:
            x_config = remote_objects['new_objects'][x_oid]
            x_object = backend.get_object(uuid=x_oid.token_uuid)
            if not x_object:
                continue
            if backend.write_config(object_id=x_oid,
                                    object_config=x_config,
                                    full_index_update=True,
                                    full_data_update=True,
                                    full_acl_update=True):
                self.synced_objects.append(x_oid.read_oid)

        # Remove outdated objects.
        for x_oid in remote_objects['outdated_objects']:
            if backend.delete_object(x_oid):
                log_msg = _("Removed {data_type}: {x_oid}", log=True)[1]
                log_msg = log_msg.format(data_type=data_type, x_oid=x_oid)
                self.logger.debug(log_msg)
                self.removed_objects.append(x_oid.read_oid)
            continue

        new_object_count = len(self.synced_objects)
        log_msg = _("Added {count} new {log_name}s:", log=True)[1]
        log_msg = log_msg.format(count=new_object_count, log_name=log_name)
        self.logger.debug(log_msg)

        all_new_object_count = len(self.synced_objects)
        if all_new_object_count > 0:
            log_msg = _("Successfully synchronized {count} {log_name}s.", log=True)[1]
            log_msg = log_msg.format(count=all_new_object_count, log_name=log_name)
            self.logger.info(log_msg)
        else:
            log_msg = _("Local token data up-to-date.", log=True)[1]
            self.logger.info(log_msg)

        return exit_status

    def sync_ssh_authorized_keys(self, **kwargs):
        # Acquire sync lock.
        lock_id = "sync_ssh_authorized_keys"
        sync_lock = locking.acquire_lock(lock_type=LOCK_TYPE, lock_id=lock_id)
        try:
            result = self._sync_ssh_authorized_keys(**kwargs)
        finally:
            sync_lock.release_lock()
        return result

    def _sync_ssh_authorized_keys(self):
        """ Try to get SSH authorized_keys from peer. """
        received_ssh_keys = {}
        exit_status = True
        try_count = 0
        max_tries = 3

        log_msg = _("Requesting authorized_keys from peer...", log=True)[1]
        self.logger.info(log_msg)

        while try_count < max_tries:
            status, \
            status_code, \
            response, \
            binary_data = self.connection.send("get_ssh_authorized_keys")
            if not status:
                try_count += 1
                log_msg = _("Error receiving SSH authorized_keys from peer: {response}", log=True)[1]
                log_msg = log_msg.format(response=response)
                self.logger.error(log_msg)
                log_msg = _("Retrying ({try_count}/{max_tries})", log=True)[1]
                log_msg = log_msg.format(try_count=try_count, max_tries=max_tries)
                self.logger.error(log_msg)
                time.sleep(1)
                continue
            received_ssh_keys = response
            break

        if not status:
            return False

        # Make sure we sync all objects we need to verify SSH keys assigned to
        # our host.
        for token_uuid in received_ssh_keys:
            # Check if we need to sync the token...
            token = backend.get_object(object_type="token",
                                        uuid=token_uuid)
            if not token:
                return
            # Token groups.
            token_groups = token.get_groups(return_type="uuid")
            for group_uuid in token_groups:
                group = backend.get_object(object_type="group",
                                            uuid=group_uuid)
                if not group:
                    return
            # User.
            user = backend.get_object(object_type="user",
                                    uuid=token.owner_uuid)
            if not user:
                return

            # Policies.
            for policy_uuid in user.policies:
                policy = backend.get_object(object_type="policy",
                                             uuid=policy_uuid)
                if not policy:
                    return

            for policy_uuid in token.policies:
                policy = backend.get_object(object_type="policy",
                                            uuid=policy_uuid)
                if not policy:
                    return

        # Save received keys to cache file.
        from otpme.lib import ssh
        # Get cached SSH keys.
        try:
            cached_ssh_keys = ssh.read_cached_ssh_keys()
        except Exception as e:
            log_msg = str(e)
            self.logger.critical(log_msg)
            exit_status = False
        # Write cache file only if SSH keys have changed.
        if exit_status:
            if received_ssh_keys != cached_ssh_keys:
                log_msg = _("List of assigned SSH tokens changed.", log=True)[1]
                self.logger.debug(log_msg)
                ssh.write_cached_ssh_keys(received_ssh_keys)

        return exit_status

    def sync_sites(self, realm, site, request_site_cert=False,
        object_types=SITES_OBJECT_TYPES, need_cluster_status=True):
        """ Get the realm and the sites from the peer, the master node of
        the given site, and write them. False if it did not give them.

        <object_types> limits what is written. <need_cluster_status>:
        without it nothing that is here already is written, because who
        the master node is must be sane. A node that starts knows it, and
        has no cluster status yet (clusterd).

        Nothing is deleted. What was done is in self.sites_status.

        The caller holds the sync lock, hostd does so for all sites. """
        from otpme.lib import host
        self.sites_status = {
                        # The sites the peer named.
                        'sites'                 : [],
                        'added'                 : 0,
                        'updated'               : 0,
                        'update_realm_ca_data'  : False,
                        }
        peer_site = backend.get_object(object_type="site",
                                        realm=realm,
                                        name=site)
        if not peer_site:
            msg = _("Unknown site: {realm}/{site}")
            msg = msg.format(realm=realm, site=site)
            raise OTPmeException(msg)

        # Get sync parameters.
        this_host = backend.get_object(uuid=config.uuid)
        sync_params = this_host.get_sync_parameters(config.realm, site,
                                                    self.connection.peer.uuid)

        # Get sites from master node. With what our code reads: the
        # peer takes the objects down to it where it stores a newer
        # version.
        command_args = dict(sync_params)
        command_args['config_versions'] = config.get_config_versions()
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send("get_sites", command_args=command_args)

        if status_code != status_codes.OK:
            log_msg = _("Error receiving sites list: {site}: {response}", log=True)[1]
            log_msg = log_msg.format(site=peer_site.oid, response=response)
            self.logger.warning(log_msg)
            return False

        site_certs = []
        update_site_certs = False
        # Get sites and their objects from response.
        for x in response:
            site_oid = oid.get(object_id=x)
            sub_site = False
            if site_oid.name.startswith(f"{peer_site.oid.name}."):
                sub_site = True
            if config.realm_master_node:
                if site_oid.site != peer_site.oid.site:
                    if not sub_site:
                        log_msg = _("Uuuh received wrong site object from site: {site}: {site_oid}", log=True)[1]
                        log_msg = log_msg.format(site=peer_site.oid, site_oid=site_oid)
                        self.logger.critical(log_msg)
                        continue
            # Remember site we synced
            self.sites_status['sites'].append(site_oid)
            # Our own site comes from a node of our own site only. What
            # another site has of it is the reduced copy: written here,
            # the CA of our site lost its key. The peer leaves our site
            # out, but it did not when it stopped being the master node
            # while it answered. Who we asked decides, and not if we are
            # the master node: that may change just as well.
            if peer_site.uuid != config.site_uuid:
                if site_oid.realm == config.realm \
                and site_oid.name == config.site:
                    log_msg = _("Ignoring our own site received from another site: {site}: {site_oid}", log=True)[1]
                    log_msg = log_msg.format(site=peer_site.oid, site_oid=site_oid)
                    self.logger.warning(log_msg)
                    continue
            # Load, verify and write all site objects.
            for x_id, encoded_config, object_checksum in response[site_oid]:
                # Get object ID.
                object_id = oid.get(object_id=x_id)
                # Check for valid object type.
                object_type = object_id.object_type
                if object_type not in SITES_OBJECT_TYPES:
                    log_msg = _("Received not permitted object from sites sync: {object_id}", log=True)[1]
                    log_msg = log_msg.format(object_id=object_id)
                    self.logger.critical(log_msg)
                    continue
                if object_type not in object_types:
                    continue
                # Get object config.
                object_config = json.decode(encoded_config, encoding="hex")
                # Load instance.
                try:
                    new_object = backend.get_instance_from_oid(object_id, object_config)
                except Exception as e:
                    log_msg = _("Failed to load object: {object_id}: {error}", log=True)[1]
                    log_msg = log_msg.format(object_id=object_id, error=e)
                    self.logger.critical(log_msg)
                    continue
                # Make sure the object is valid.
                try:
                    validate_received_object(site_oid, new_object)
                except Exception as e:
                    log_msg = _("Received invalid object: {error}", log=True)[1]
                    log_msg = log_msg.format(error=e)
                    self.logger.critical(log_msg)
                    continue

                # Get OID.
                x_oid = new_object.oid
                # Get object config to write to backend.
                object_config = new_object.object_config.copy()
                # Get current object.
                cur_object = backend.get_object(object_id=x_oid)
                if cur_object:
                    # No need to update object if checksum matches.
                    sync_checksum = backend.get_sync_checksum(x_oid)
                    if not request_site_cert:
                        if sync_checksum == object_checksum:
                            continue
                    # We to stop if cluster is not ready, because we need a
                    # sane master node status.
                    if self.host_type == "node":
                        if need_cluster_status:
                            if not config.cluster_status:
                                break
                    # Dont update sub sites from parent sites. Sub sites are synced
                    # from their own sites.
                    if config.realm_master_node:
                        if sub_site:
                            continue
                    # Nor our own sub sites from the master site: we
                    # added them and hold them whole, the master site
                    # has the reduced copy. Taking it, the parent site
                    # lost what makes it the parent (SUB).
                    # The sites send their units and CA too.
                    if self.host_type == "node":
                        if object_type == "site":
                            if peer_site.uuid != config.site_uuid:
                                if cur_object.sub == config.site_uuid:
                                    continue
                    if config.master_node:
                        # Realm/site objects need some special handling (e.g.
                        # preserve auth/sync settings.
                        if object_type == "realm" or object_type == "site":
                            callback = config.get_callback()
                            callback.disable()
                            keep_local_settings(cur_object, new_object,
                                                callback=callback)
                            # Update object config.
                            new_object.update_object_config()
                            # Get object config of updated object.
                            object_config = new_object.object_config.copy()
                    # Update sync checksum of object.
                    object_config['SYNC_CHECKSUM'] = object_checksum
                    self.sites_status['updated'] += 1
                    log_msg = _("Updating object: {oid}", log=True)[1]
                    log_msg = log_msg.format(oid=x_oid)
                    self.logger.info(log_msg)
                    if self.host_type == "node":
                        if config.master_node:
                            if request_site_cert:
                                update_site_certs = True
                        else:
                            update_site_certs = True
                else:
                    # Do not (re)-add own sub site from master site (e.g. delete on this site).
                    if not config.realm_master_node:
                        if sub_site:
                            continue
                    log_msg = _("Adding new object: {oid}", log=True)[1]
                    log_msg = log_msg.format(oid=x_oid)
                    self.logger.info(log_msg)
                    self.sites_status['added'] += 1
                    update_site_certs = True

                # Write object to backend. We cannot use new_object._write() because this
                # triggers other things we do not want/need on sync.
                try:
                    backend.write_config(object_id=x_oid,
                                    object_config=object_config,
                                    full_data_update=True,
                                    full_acl_update=True,
                                    full_index_update=True,
                                    full_ldif_update=True)
                except Exception as e:
                    log_msg = _("Failed to write object: {oid}: {error}", log=True)[1]
                    log_msg = log_msg.format(oid=x_oid, error=e)
                    self.logger.critical(log_msg)
                    config.raise_exception()
                # For CAs we have to update CA data and reload daemons.
                if object_type == "ca":
                    self.sites_status['update_realm_ca_data'] = True
                if object_type == "site":
                    if request_site_cert:
                        update_site_certs = True
                    if update_site_certs:
                        site_certs.append({
                                        'name'  : new_object.name,
                                        'realm' : new_object.realm,
                                        'cert'  : new_object.cert,
                                    })

        # Update site certs.
        if update_site_certs:
            host.update_data(site_certs=site_certs,
                            force_site_certs=request_site_cert)
        return True

    def update_realm_ca_data(self):
        """ Update realm CA data, which reloads daemons. """
        if self.host_type == "node":
            if not config.realm_master_node:
                return
        log_msg = _("Updating realm CA data...", log=True)[1]
        self.logger.info(log_msg)
        realm = backend.get_object(uuid=config.realm_uuid)
        realm.update_ca_data(force=True, verify_acls=False)

    def do_sync(self, sync_type="objects", sync_last_used=False,
        ignore_changed_objects=False, skip_object_deletion=False,
        sync_older_objects=False, max_tries=3, resync=False,
        offline=False, remove_orphan_objects=False,
        realm=config.realm, site=config.site, request_site_cert=False,
        sites_object_types=SITES_OBJECT_TYPES, need_cluster_status=True):
        """ Sync objects with realm/site. """
        sync_status = False

        if sync_type == "objects":
            sync_status = self.sync_objects(realm=realm,
                                site=site,
                                resync=resync,
                                max_tries=max_tries,
                                sync_last_used=sync_last_used,
                                sync_older_objects=sync_older_objects,
                                skip_object_deletion=skip_object_deletion,
                                remove_orphan_objects=remove_orphan_objects,
                                ignore_changed_objects=ignore_changed_objects)

        elif sync_type == "used_otps":
            if not self.connection:
                msg = _("Unable to sync without connection to syncd.")
                raise OTPmeException(msg)
            sync_status = self._sync_token_data(data_type="otp",
                                                offline=offline)
        elif sync_type == "token_counters":
            if not self.connection:
                msg = _("Unable to sync without connection to syncd.")
                raise OTPmeException(msg)
            sync_status = self._sync_token_data(data_type="counter",
                                                offline=offline)
        elif sync_type == "ssh_authorized_keys":
            if not self.connection:
                msg = _("Unable to sync without connection to syncd.")
                raise OTPmeException(msg)
            sync_status = self.sync_ssh_authorized_keys()
        elif sync_type == "sites":
            if not self.connection:
                msg = _("Unable to sync without connection to syncd.")
                raise OTPmeException(msg)
            sync_status = self.sync_sites(realm=realm,
                                site=site,
                                object_types=sites_object_types,
                                request_site_cert=request_site_cert,
                                need_cluster_status=need_cluster_status)
            if sync_status:
                if self.sites_status['update_realm_ca_data']:
                    self.update_realm_ca_data()
                update_realm_data(self.logger)
        else:
            msg = _("Unknown sync type: {sync_type}")
            msg = msg.format(sync_type=sync_type)
            raise OTPmeException(msg)

        ## Close sync connection.
        #if self.connection:
        #    self.connection.close()

        return sync_status

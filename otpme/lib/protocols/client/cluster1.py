# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

import otpme
from otpme.lib import oid
from otpme.lib import trash
from otpme.lib import config
from otpme.lib import backend
from otpme.lib.protocols import status_codes
from otpme.lib.protocols.otpme_client import OTPmeClient1

from otpme.lib.exceptions import *

REGISTER_BEFORE = []
REGISTER_AFTER = []
PROTOCOL_VERSION = "OTPme-cluster-1.0"

def register():
    config.register_otpme_protocol("clusterd", PROTOCOL_VERSION)

class OTPmeClusterP1(OTPmeClient1):
    """ Class that implements management client for protocol OTPme-cluster-1.0. """
    def __init__(self, **kwargs):
        self.daemon = "clusterd"
        self.name = PROTOCOL_VERSION
        # Get logger
        self.logger = config.logger
        super().__init__(self.daemon, **kwargs)

    def ping(self):
        """ Send 'ping' command to clusterd. """
        command = "ping"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args)
        return response

    def disable_node(self):
        """ Disable node. """
        command = "disable_node"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            msg = _("Failed to send disable node command: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def write(self, object_id, object_config, index_journal=None,
        ldif_journal=None, acl_journal=None, full_acl_update=False,
        full_ldif_update=False, full_index_update=False,
        full_data_update=False, use_index_journal=True,
        use_acl_journal=True, use_ldif_journal=True,
        object_uuid=None, last_used=None):
        """ Send object to peer. """
        command = "write"
        command_args = {}
        command_args['object_id'] = object_id
        command_args['object_config'] = object_config
        command_args['acl_journal'] = acl_journal
        command_args['ldif_journal'] = ldif_journal
        command_args['index_journal'] = index_journal
        command_args['use_acl_journal'] = use_acl_journal
        command_args['use_ldif_journal'] = use_ldif_journal
        command_args['use_index_journal'] = use_index_journal
        command_args['full_acl_update'] = full_acl_update
        command_args['full_ldif_update'] = full_ldif_update
        command_args['full_data_update'] = full_data_update
        command_args['full_index_update'] = full_index_update
        command_args['object_uuid'] = object_uuid
        command_args['last_used'] = last_used
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args)
        if not status:
            if status_code == status_codes.MASTER_NODE_WRITE:
                # Its own exception, so the caller can tell this apart from
                # a connection that broke. The peer is the master and will
                # not take a tree object; trying again on a new connection
                # would get the same answer.
                msg = _("Peer is master node: {object_id}: {response}")
                msg = msg.format(object_id=object_id, response=response)
                raise MasterNodeWrite(msg)
            msg = _("Failed to send object: {object_id}: {response}")
            msg = msg.format(object_id=object_id, response=response)
            raise OTPmeException(msg)
        return response

    def object_exists(self, object_id):
        """ Check if object exists on peer. """
        command = "object_exists"
        command_args = {}
        command_args['object_id'] = object_id
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args)
        if not status:
            msg = _("Failed to check if object exists: {object_id}: {response}")
            msg = msg.format(object_id=object_id, response=response)
            if status_code == status_codes.NO_CLUSTER_SERVICE:
                raise NoClusterService(msg)
            raise OTPmeException(msg)
        return response

    def delete(self, object_id, object_uuid):
        """ Delete object on peer. """
        command = "delete"
        command_args = {}
        command_args['object_id'] = object_id
        command_args['object_uuid'] = object_uuid
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args)
        if not status:
            msg = _("Failed to delete object: {object_id}: {response}")
            msg = msg.format(object_id=object_id, response=response)
            if status_code == status_codes.NO_CLUSTER_SERVICE:
                raise NoClusterService(msg)
            raise OTPmeException(msg)
        return response

    def rename(self, object_id, new_object_id):
        """ Rename object on peer. """
        command = "rename"
        command_args = {}
        command_args['object_id'] = object_id
        command_args['new_object_id'] = new_object_id
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args)
        if not status:
            msg = _("Failed to rename object: {object_id}: {response}")
            msg = msg.format(object_id=object_id, response=response)
            raise OTPmeException(msg)
        return response

    #def acquire_lock(self, lock_type, lock_id, write):
    #    """ Acquire lock on peer. """
    #    command = "acquire_lock"
    #    command_args = {}
    #    command_args['lock_type'] = lock_type
    #    command_args['lock_id'] = lock_id
    #    command_args['write'] = write
    #    status, \
    #    status_code, \
    #    response, \
    #    binary_data = self.connection.send(command, command_args)
    #    if not status:
    #        msg = _("Failed to send lock request: {lock_id}: {response}")
    #        msg = msg.format(lock_id=lock_id, response=response)
    #        raise LockWaitAbort(msg)
    #    return response

    #def release_lock(self, lock_id, write):
    #    """ Release lock on peer. """
    #    command = "release_lock"
    #    command_args = {}
    #    command_args['lock_id'] = lock_id
    #    command_args['write'] = write
    #    status, \
    #    status_code, \
    #    response, \
    #    binary_data = self.connection.send(command, command_args)
    #    if not status:
    #        msg = _("Failed to send lock release request: {lock_id}: {response}")
    #        msg = msg.format(lock_id=lock_id, response=response)
    #        raise UnknownLock(msg)
    #    return response

    def get_data_revision(self):
        """ Get data revision from peer. """
        command = "get_data_revision"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            msg = _("Failed to get data revision: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def get_checksums(self):
        """ Get cluster checksums. """
        command = "get_checksums"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            msg = _("Failed to get cluster checksums: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def get_full_checksums(self):
        """ Get cluster full checksums. """
        command = "get_full_checksums"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            msg = _("Failed to get cluster checksums: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def get_index_checksums(self):
        """ Get cluster ndex checksums. """
        command = "get_index_checksums"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            msg = _("Failed to get cluster checksums: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def trash_write(self, trash_id, object_id, object_data, deleted_by):
        """ Send trash object to peer. """
        command = "trash_write"
        command_args = {}
        command_args['trash_id'] = trash_id
        command_args['object_id'] = object_id
        command_args['object_data'] = object_data
        command_args['deleted_by'] = deleted_by
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args)
        if not status:
            msg = _("Failed to send trash object: {object_id}: {response}")
            msg = msg.format(object_id=object_id, response=response)
            raise OTPmeException(msg)
        return response

    def trash_delete(self, trash_id):
        """ Send trash delete request to peer. """
        command = "trash_delete"
        command_args = {}
        command_args['trash_id'] = trash_id
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args)
        if not status:
            msg = _("Failed to send trash delete request: {trash_id}: {response}")
            msg = msg.format(trash_id=trash_id, response=response)
            raise OTPmeException(msg)
        return response

    def trash_empty(self, trash_data):
        """ Send trash empty request to peer. """
        import json
        command = "trash_empty"
        try:
            trash_data = json.loads(trash_data)
        except Exception as e:
            msg = _("Unable to decode trash data: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg)
        try:
            full = trash_data['full']
        except Exception:
            full = False
        try:
            auth_token = trash_data['auth_token']
        except Exception:
            auth_token = None
        command_args = {
                        'full'          : full,
                        'auth_token'    : auth_token,
                        }
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args)
        if not status:
            msg = _("Failed to send trash empty request: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def last_used_write(self, object_type, objects):
        """ Send last used times to peer. """
        command = "last_used_write"
        command_args = {}
        command_args['object_type'] = object_type
        command_args['objects'] = objects
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args)
        if not status:
            msg = _("Failed to send last used times: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def set_state(self, shared_dict_name, state_id, state_data, expiry):
        """ Send state to peer. """
        command = "set_state"
        command_args = {}
        command_args['shared_dict_name'] = shared_dict_name
        command_args['state_id'] = state_id
        command_args['state_data'] = state_data
        command_args['expiry'] = expiry
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args)
        if not status:
            msg = _("Failed to set state: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def cluster_lock(self, lock_id, owner, ttl):
        """ Ask the master for a lock. True if we hold it now. """
        command = "cluster_lock"
        command_args = {}
        command_args['lock_id'] = lock_id
        command_args['owner'] = owner
        command_args['ttl'] = ttl
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args)
        if not status:
            msg = _("Failed to get cluster lock: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response == "granted"

    def cluster_unlock(self, lock_id, owner):
        """ Give a lock back to the master. """
        command = "cluster_unlock"
        command_args = {}
        command_args['lock_id'] = lock_id
        command_args['owner'] = owner
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args)
        if not status:
            msg = _("Failed to release cluster lock: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def del_state(self, shared_dict_name, state_id):
        """ Tell peer a state is spent. """
        command = "del_state"
        command_args = {}
        command_args['shared_dict_name'] = shared_dict_name
        command_args['state_id'] = state_id
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args)
        if not status:
            msg = _("Failed to delete state: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def sync(self, skip_deletions=True):
        """ Sync data objects with peer. """
        object_types = config.get_cluster_object_types()
        return_attributes = ['full_oid', 'sync_checksum']
        result = backend.search(object_types=object_types,
                                attribute="uuid",
                                value="*",
                                return_attributes=return_attributes)
        local_objects = {}
        for x_uuid in result:
            x_oid = result[x_uuid]['full_oid']
            x_checksum = result[x_uuid]['sync_checksum']
            local_objects[x_oid] = {}
            local_objects[x_oid]['sync_checksum'] = x_checksum

        command = "sync"
        command_args = {'remote_objects':local_objects}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if status_code == status_codes.NO_CLUSTER_QUORUM:
            raise OTPmeException(response)
        if not status:
            raise OTPmeException(response)
        synced_objects = []
        for x_oid in response:
            x_oid = oid.get(x_oid)
            try:
                x_data = response[x_oid]
            except KeyError:
                continue
            if not x_data:
                continue
            if hasattr(x_oid, "user_uuid"):
                if x_oid.user_uuid:
                    if not backend.get_oid(x_oid.user_uuid):
                        continue
            if hasattr(x_oid, "token_uuid"):
                if x_oid.token_uuid:
                    if not backend.get_oid(x_oid.token_uuid):
                        continue
            if hasattr(x_oid, "accessgroup_uuid"):
                if x_oid.accessgroup_uuid:
                    if not backend.get_oid(x_oid.accessgroup_uuid):
                        continue
            x_config = x_data['object_config']
            x_checksum = x_config['SYNC_CHECKSUM']
            log_msg = _("Writing received object: {x_oid} ({x_checksum})", log=True)[1]
            log_msg = log_msg.format(x_oid=x_oid, x_checksum=x_checksum)
            self.logger.debug(log_msg)
            x_uuid = x_config['UUID']
            backend.write_config(x_oid,
                                object_config=x_config,
                                full_index_update=True,
                                full_data_update=True,
                                full_ldif_update=True,
                                full_acl_update=True,
                                cluster=False)
            synced_objects.append(x_oid)
        log_msg = _("Synced {count} objects from peer: {peer_name}", log=True)[1]
        log_msg = log_msg.format(count=len(synced_objects), peer_name=self.peer.name)
        self.logger.info(log_msg)
        if skip_deletions:
            return response
        # Remove deleted objects.
        for x_oid in local_objects:
            if x_oid in response:
                continue
            x_oid = oid.get(x_oid)
            try:
                backend.delete_object(x_oid, cluster=False)
            except UnknownObject:
                pass
        return response

    def sync_last_used(self):
        """ Sync last used times. """
        log_msg = _("Syncing last used times...", log=True)[1]
        self.logger.info(log_msg)
        object_types = config.get_cluster_object_types()
        # Get timestamps from peer.
        command = "get_last_used"
        command_args = {'object_types':object_types}
        status, \
        status_code, \
        remote_last_used, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        local_last_used = backend.get_last_used_times(object_types)
        # Process last used timestamps from peer.
        for x_type in remote_last_used:
            if x_type not in object_types:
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
                    local_last_used_time = 0.0
                if str(local_last_used_time) == str(timestamp):
                    continue
                updates[x_uuid] = timestamp
            # Finally set last used times.
            if updates:
                backend.set_last_used_times(x_type, updates)
        return True

    def sync_states(self):
        """ Take over the short-lived states the peer holds.

        WebAuthn and tiqr states, handed on by the states sync only to
        the nodes online at the time. Run while this node comes up, so
        a flow that started elsewhere can still be finished here.

        Only what is missing is added, each with the seconds it has left
        on the peer -- counted from now on this node's clock, so the two
        clocks never have to agree. Nothing local is dropped: whatever
        this node has but the peer does not was either made here in the
        meantime or runs out within minutes by itself. """
        # Here rather than at the top: clusterd imports the protocols.
        import time
        from otpme.lib import multiprocessing
        from otpme.lib.daemon.clusterd import SUPPORTED_STATE_DICTS
        log_msg = _("Syncing states...", log=True)[1]
        self.logger.info(log_msg)
        command = "get_states"
        status, \
        status_code, \
        remote_states, \
        binary_data = self.connection.send(command, {}, timeout=None)
        if not status:
            raise OTPmeException(remote_states)
        added = 0
        for state_id, entry in remote_states.items():
            shared_dict_name = state_id.split(":")[0]
            if shared_dict_name not in SUPPORTED_STATE_DICTS:
                log_msg = _("Got state of unsupported dict from peer: {state_id}", log=True)[1]
                log_msg = log_msg.format(state_id=state_id)
                self.logger.warning(log_msg)
                continue
            shared_dict = getattr(multiprocessing, shared_dict_name, None)
            if shared_dict is None:
                continue
            if state_id in shared_dict:
                continue
            try:
                ttl = int(entry['ttl'])
                state_data = dict(entry['data'])
            except (KeyError, TypeError, ValueError):
                continue
            if ttl <= 0:
                continue
            state_data['state_expires'] = time.time() + ttl
            shared_dict.add(key=state_id, value=state_data, expire=ttl)
            added += 1
        log_msg = _("Took over {count} states from peer.", log=True)[1]
        log_msg = log_msg.format(count=added)
        self.logger.info(log_msg)
        return True

    def sync_trash(self):
        """ Sync trash with peer. """
        command = "sync_trash"
        local_objects = trash.get_trash_data()
        command_args = {'remote_objects':local_objects}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if status_code == status_codes.NO_CLUSTER_QUORUM:
            raise OTPmeException(response)
        if not status:
            raise OTPmeException(response)
        synced_objects = []
        for x_trash_id in response:
            if response[x_trash_id] is None:
                continue
            for x_oid in response[x_trash_id]:
                log_msg = _("Writing received trash object: {x_oid} ({x_trash_id})", log=True)[1]
                log_msg = log_msg.format(x_oid=x_oid, x_trash_id=x_trash_id)
                self.logger.debug(log_msg)
                x_object_data = response[x_trash_id][x_oid]['object_data']
                x_deleted_by = response[x_trash_id][x_oid]['deleted_by']
                try:
                    trash.write_entry(trash_id=x_trash_id,
                                    object_id=x_oid,
                                    object_data=x_object_data,
                                    deleted_by=x_deleted_by)
                except Exception as e:
                    log_msg = _("Failed to add trash entry: {x_oid}: {x_trash_id}: {e}", log=True)[1]
                    log_msg = log_msg.format(x_oid=x_oid, x_trash_id=x_trash_id, e=e)
                    self.logger.warning(log_msg)
                    config.raise_exception()
                else:
                    synced_objects.append(x_oid)
        # Remove deleted trash objects.
        for x_trash_id in local_objects:
            if x_trash_id in response:
                continue
            try:
                trash.delete(trash_id=x_trash_id, cluster=False)
            except Exception as e:
                log_msg = _("Failed to delete trash ID: {x_trash_id}: {e}", log=True)[1]
                log_msg = log_msg.format(x_trash_id=x_trash_id, e=e)
                self.logger.warning(log_msg)
        log_msg = _("Synced {count} trash objects from peer: {peer_name}", log=True)[1]
        log_msg = log_msg.format(count=len(synced_objects), peer_name=self.peer.name)
        self.logger.info(log_msg)
        return response

    def deconfigure_floating_ip(self):
        """ Deconfigure floating IP. """
        command = "deconfigure_floating_ip"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            msg = _("Failed to send deconfigure floating IP request: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def set_node_online(self):
        """ Mark node as online.

        And say which object config versions our code writes, and
        which OTPme version it is. Said here because this is sent once
        for every connection to a peer, and an update of the code means
        a restart, and so a new one.
        """
        command = "set_node_online"
        command_args = {
                    'config_versions'   : config.get_config_versions(),
                    'otpme_version'     : otpme.__version__,
                    }
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        return status

    def set_node_sync(self, sync_time):
        """ Mark node as in sync. """
        command = "set_node_sync"
        command_args = {'sync_time':sync_time}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        return status

    def unset_node_sync(self):
        """ Mark node as NOT in sync. """
        command = "unset_node_sync"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        return status

    def do_nsscache_sync(self):
        """ Do nsscache sync. """
        command = "do_nsscache_sync"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        return status

    def do_radius_reload(self):
        """ Do radius reload. """
        command = "do_radius_reload"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        return status

    def do_daemon_reload(self):
        """ Send daemon reload command. """
        command = "do_daemon_reload"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        return status

    def get_master_sync_status(self):
        """ Get node master sync status. """
        command = "get_master_sync_status"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        return status

    def get_node_sync_status(self):
        """ Get node sync status. """
        command = "get_node_sync_status"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        return status

    def get_cluster_status(self):
        """ Get cluster status. """
        command = "get_cluster_status"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            msg = _("Failed to get cluster status: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def get_cluster_quorum(self):
        """ Get cluster quorum. """
        command = "get_cluster_quorum"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            msg = _("Failed to get cluster quorum: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def get_node_vote(self):
        """ Get node vote. """
        command = "get_node_vote"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            msg = _("Failed to get node vote: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def get_member_nodes(self):
        """ Get cluster member nodes. """
        command = "get_member_nodes"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            msg = _("Failed to get cluster nodes: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def get_master_node(self):
        """ Get master node name. """
        command = "get_master_node"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            msg = _("Failed to get master node.")
            raise UnknownMasterNode(msg)
        return response

    def set_required_votes(self, required_votes):
        """ Set cluster required node votes. """
        command = "set_required_votes"
        command_args = {'required_votes':required_votes}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            msg = _("Failed to set required cluster votes: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def set_master_failover(self):
        """ Set master failover status. """
        command = "set_master_failover"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            msg = _("Setting master failover status failed: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def start_master_failover(self):
        """ Do master failover on master mode. """
        command = "start_master_failover"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            raise OTPmeException(response)
        return response

    def start_service_shutdown(self):
        """ Stop node services (e.g. on node disable). """
        command = "start_service_shutdown"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            raise OTPmeException(response)
        return response

    def stop_service_shutdown(self):
        """ Start node services again (e.g. on node enable). """
        command = "stop_service_shutdown"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            msg = _("Stopping service shutdown failed: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

    def get_service_shutdown_status(self):
        """ Get service shutdown status. """
        command = "get_service_shutdown_status"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        return status

    def get_master_failover_status(self):
        """ Do master failover. """
        command = "get_master_failover_status"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        return status

    def do_master_failover(self):
        """ Do master failover. """
        command = "do_master_failover"
        command_args = {}
        status, \
        status_code, \
        response, \
        binary_data = self.connection.send(command, command_args, timeout=None)
        if not status:
            msg = _("Master failover request failed: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        return response

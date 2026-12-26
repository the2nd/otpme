# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import re
import time
import glob
import shutil
import signal
import setproctitle
from functools import wraps

try:
    import simdjson as json
except Exception:
    try:
        import ujson as json
    except Exception:
        import json

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import log
from otpme.lib import oid
from otpme.lib import cache
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import locking
from otpme.lib import nsscache
from otpme.lib import maintenance
from otpme.lib import cluster_lock
from otpme.lib import filetools
from otpme.lib import connections
from otpme.lib import sign_key_cache
from otpme.lib import multiprocessing
from otpme.lib.protocols import status_codes
from otpme.lib.daemon.otpme_daemon import OTPmeDaemon
from otpme.lib.daemon.controld import send_daemon_command
#from otpme.lib.classes.object_config import ObjectConfig
from otpme.lib.freeradius.utils import send_command as freeradius_command

from otpme.lib.exceptions import *

JOURNAL_LOCK_TYPE = "cluster_journal"

default_callback = config.get_callback()

REGISTER_BEFORE = ['otpme.lib.daemon.controld']
REGISTER_AFTER = []

# What a connection to a master node that is not there, or switches,
# fails with: the node disabled checks ask again and say nothing.
# OSError takes in ConnectionError, timeouts, "No route to host" and
# SSL errors. Anything else they log, see node_disabled_check().
MASTER_CONNECT_FAILURES = (OSError,
                        ConnectionTimeout,
                        NoClusterService,
                        MasterFailover)

SUPPORTED_STATE_DICTS = [
                        'fido2_reg_states',
                        'passkey_reg_states',
                        'fido2_auth_states',
                        'tiqr_auth_results',
                        'totp_enroll_states',
                        'otp_push_states',
                        ]

# Kept in states_sync_synced_nodes next to the per-node entries, as
# "<state_id>:@released": the version of a state whose writer has been
# let go already. "@" cannot be part of a node name.
STATE_RELEASED_MARKER = "@released"

CLUSTER_IN_JOURNAL_NAME = "cluster_in_journal"
CLUSTER_IN_JOURNAL_DIR = os.path.join(config.spool_dir, CLUSTER_IN_JOURNAL_NAME)
CLUSTER_OUT_JOURNAL_NAME = "cluster_out_journal"
CLUSTER_OUT_JOURNAL_DIR = os.path.join(config.spool_dir, CLUSTER_OUT_JOURNAL_NAME)

TRASH_JOURNAL_DIR = os.path.join(CLUSTER_OUT_JOURNAL_DIR, "trash")
# How long the initial sync waits for the node it elected to know a master
# node (status_codes.NO_MASTER_NODE), before it counts as a failed try.
NO_MASTER_NODE_WAIT = 60
OBJECTS_JOURNAL_DIR = os.path.join(CLUSTER_OUT_JOURNAL_DIR, "objects")
SESSIONS_JOURNAL_DIR = os.path.join(CLUSTER_OUT_JOURNAL_DIR, "sessions")

# The fewest processes that write to one peer when the node object says
# nothing. Eight because that is what the session workers have always
# used, so nothing changes for them on a node of up to 32 cores, and
# because it is in the range the ACL walk was measured in: four of its
# workers gave 2.6 times and ten gave 3.8. Above that it is a quarter of
# the cores, the same share the walk takes.
CLUSTER_WRITE_PROCS_MIN = 8

# How often something that lasts is said again, in seconds. A few of these
# messages describe a state that does not go away by itself, and the loops
# they sit in come round several times a second, so saying it every time
# would bury it and saying it once would lose it.
REPEAT_LOG_INTERVAL = 300

def register():
    """ Register OTPme daemon. """
    config.register_otpme_daemon("clusterd")
    multiprocessing.register_shared_dict("node_vote")
    multiprocessing.register_shared_dict("ready_nodes")
    multiprocessing.register_shared_dict("master_node")
    # The locks the master gives out, see cluster_lock.py. Every node
    # has one, only the one of the master is used.
    multiprocessing.register_shared_dict("cluster_locks")
    multiprocessing.register_shared_dict("online_nodes")
    # The object config versions the code of each peer node writes, as
    # it said when it set itself online (see OTPmeClusterP1's
    # set_node_online()). "otpme-site upgrade" reads it to know
    # whether every node can read what it is about to store.
    multiprocessing.register_shared_dict("node_config_versions")
    # And the OTPme version it runs, for the same.
    multiprocessing.register_shared_dict("node_otpme_versions")
    multiprocessing.register_shared_dict("member_nodes")
    multiprocessing.register_shared_list("pause_writes")
    multiprocessing.register_shared_dict("master_failover_blockers")
    multiprocessing.register_shared_dict("service_shutdown_blockers")
    multiprocessing.register_shared_dict("cluster_quorum")
    multiprocessing.register_shared_dict("node_connections")
    multiprocessing.register_shared_list("master_sync_done")
    multiprocessing.register_shared_dict("member_candidates")
    multiprocessing.register_shared_dict("radius_reload_queue")
    multiprocessing.register_shared_dict("daemon_reload_queue")
    multiprocessing.register_shared_dict("nsscache_sync_queue")
    multiprocessing.register_shared_dict("peer_nodes_set_online")
    multiprocessing.register_shared_dict("last_used_sync_queue")
    multiprocessing.register_shared_dict("last_used_synced_nodes")
    multiprocessing.register_shared_dict("states_sync_queue")
    multiprocessing.register_shared_dict("states_sync_synced_nodes")
    register_cluster_journal()

def register_cluster_journal():
    """ Directory to store cluster journal. """
    locking.register_lock_type(JOURNAL_LOCK_TYPE, module=__file__)
    config.register_config_var("cluster_in_journal_dir", str, CLUSTER_IN_JOURNAL_DIR)
    config.register_config_var("cluster_out_journal_dir", str, CLUSTER_OUT_JOURNAL_DIR)
    backend.register_data_dir(name=CLUSTER_IN_JOURNAL_NAME,
                            path=CLUSTER_IN_JOURNAL_DIR,
                            drop=True,
                            perms=0o770)
    backend.register_data_dir(name=CLUSTER_OUT_JOURNAL_NAME,
                            path=CLUSTER_OUT_JOURNAL_DIR,
                            drop=True,
                            perms=0o770)

def get_cluster_write_procs():
    """ How many processes write the journal to one peer.

    What the node object says, or the cores if it says nothing. The same
    number for the objects and for the sessions: both of them wait for the
    peer to write something away, and how many of those may run at once is
    one question, not two.

    Read once, when the process that needs it starts, so a change takes
    effect when the daemon is restarted.
    """
    procs = None
    try:
        node_object = backend.get_object(object_type="node", uuid=config.uuid)
    except Exception:
        node_object = None
    if node_object:
        try:
            procs = node_object.get_config_parameter("cluster_write_procs")
        except Exception:
            procs = None
    if procs:
        return procs
    try:
        cores = len(os.sched_getaffinity(0))
    except AttributeError:
        # Not on this platform. Then it is the machine's cores and not
        # the ones this process was given.
        cores = os.cpu_count() or 1
    return max(CLUSTER_WRITE_PROCS_MIN, int(cores / 4))

def check_cluster_status(skip_master_failover=False):
    # A service shutdown (e.g. node disable) must also stop daemons that
    # continue to work on master failover (e.g. authd).
    if config.service_shutdown:
        msg = _("Ongoing service shutdown.")
        raise ServiceShutdown(msg)
    if not skip_master_failover:
        if config.master_failover:
            msg = _("Ongoing master failover.")
            raise MasterFailover(msg)
    if not config.cluster_quorum:
        msg = _("No cluster quorum.")
        raise ClusterQuorum(msg)
    if not config.cluster_status:
        msg = _("Cluster not ready.")
        raise ClusterStatus(msg)

def cluster_nsscache_sync():
    if config.use_api:
        return
    if config.one_node_setup:
        return
    multiprocessing.nsscache_sync_queue.clear()
    sync_time = time.time()
    try:
        multiprocessing.nsscache_sync_queue[sync_time] = []
    except ValueError:
        pass
    if not multiprocessing.cluster_out_event:
        return
    multiprocessing.cluster_out_event.set()

def cluster_radius_reload():
    if config.use_api:
        return
    # Done by controld, which logs how it went: FreeRADIUS may run as
    # another user than we do.
    try:
        freeradius_command("reload_freeradius")
    except NotRunning:
        # FreeRADIUS runs under controld. Without it there is nothing to
        # reload, and it reads the current data when it starts (a join).
        pass
    except Exception as e:
        log_msg = _("Failed to reload radius: {error}", log=True)[1]
        log_msg = log_msg.format(error=e)
        config.logger.critical(log_msg)
    if config.one_node_setup:
        return
    multiprocessing.radius_reload_queue.clear()
    reload_time = time.time() + 5
    try:
        multiprocessing.radius_reload_queue[reload_time] = []
    except ValueError:
        pass
    if not multiprocessing.cluster_out_event:
        return
    multiprocessing.cluster_out_event.set()

def cluster_daemon_reload():
    if config.use_api:
        return False
    if config.one_node_setup:
        return False
    if config.host_type != "node":
        return False
    if not multiprocessing.cluster_out_event:
        return False
    multiprocessing.daemon_reload_queue.clear()
    reload_time = time.time() + 5
    try:
        multiprocessing.daemon_reload_queue[reload_time] = []
    except ValueError:
        pass
    multiprocessing.cluster_out_event.set()
    return True

def cluster_sync_object(action, object_id=None, object_uuid=None,
    object_type=None, object_data=None, old_object_id=None,
    new_object_id=None, state_id=None, expiry=None, index_journal=None,
    acl_journal=None, full_acl_update=False, full_index_update=False,
    trash_id=None, deleted_by=None, wait_for_write=True):
    if config.host_type != "node":
        return (None, None)
    if not multiprocessing.cluster_out_event:
        return (None, None)
    if config.one_node_setup:
        return (None, None)
    if config.two_node_setup:
        if len(multiprocessing.online_nodes) == 0:
            if action != "delete":
                if action != "trash_delete":
                    return (None, None)
            wait_for_write = False
    while len(multiprocessing.pause_writes) > 0:
        time.sleep(0.1)

    timestamp = time.time_ns()
    if action == "last_used_write":
        # Store in shared dict instead of filesystem journal.
        # Value is a flat string "object_type|timestamp".
        _object_type = object_id.object_type if object_id else ""
        multiprocessing.last_used_sync_queue[object_uuid] = f"{_object_type}|{object_data}"
        multiprocessing.cluster_out_event.set()
        return (None, None)
    if action == "state_sync":
        # Value is a flat string "action|expiry|timestamp".
        multiprocessing.states_sync_queue[state_id] = f"set|{expiry}|{timestamp}"
        object_event_name = f"/cluster_journal_{timestamp}"
        object_event = multiprocessing.Event(object_event_name)
        multiprocessing.cluster_out_event.set()
        return (object_event, timestamp)
    if action == "state_delete":
        # One queue for both directions, keyed by the state id: a
        # delete queued after a set replaces it, which is the order we
        # want anyway -- a node that never got the set has nothing to
        # delete, and one that did gets rid of it.
        #
        # No event. Nobody waits for a delete: the local copy is gone
        # before this returns, which is what stops the node the caller
        # is on, and the peers only have to catch up. Blocking a login
        # for that would be latency spent on nothing.
        multiprocessing.states_sync_queue[state_id] = f"delete||{timestamp}"
        multiprocessing.cluster_out_event.set()
        return (None, timestamp)
    if action == "write":
        journal_id = object_uuid
        if object_type in config.tree_object_types:
            journal_dir = OBJECTS_JOURNAL_DIR
        else:
            journal_dir = SESSIONS_JOURNAL_DIR
    if action == "delete":
        journal_id = object_uuid
        if object_type == "session":
            journal_dir = SESSIONS_JOURNAL_DIR
        else:
            journal_dir = OBJECTS_JOURNAL_DIR
    if action == "rename":
        journal_id = object_uuid
        journal_dir = OBJECTS_JOURNAL_DIR
    if action == "trash_write":
        journal_id = timestamp
        journal_dir = TRASH_JOURNAL_DIR
    if action == "trash_delete":
        journal_id = timestamp
        journal_dir = TRASH_JOURNAL_DIR
    if action == "trash_empty":
        journal_id = timestamp
        journal_dir = TRASH_JOURNAL_DIR

    while True:
        try:
            cluster_journal_entry = ClusterJournalEntry(journal_id=journal_id,
                                                        journal_dir=journal_dir,
                                                        timestamp=timestamp,
                                                        object_uuid=object_uuid)
            cluster_journal_entry.lock(write=True)
        except ObjectDeleted:
            continue
        break

    if action == "delete":
        if cluster_journal_entry.committed:
            cluster_journal_entry.release()
            while True:
                events = cluster_journal_entry.get_object_events()
                for object_event in events:
                    object_event.set()
                    object_event.unlink()
                try:
                    cluster_journal_entry.delete()
                    cluster_journal_entry = ClusterJournalEntry(journal_id=journal_id,
                                                                journal_dir=journal_dir,
                                                                timestamp=timestamp,
                                                                object_uuid=object_uuid)
                    cluster_journal_entry.lock(write=True)
                except ObjectDeleted:
                    continue
                break

    try:
        if object_id:
            cluster_journal_entry.object_id = object_id
        if object_type:
            cluster_journal_entry.object_type = object_type
        if trash_id:
            cluster_journal_entry.trash_id = trash_id
        if deleted_by:
            cluster_journal_entry.deleted_by = deleted_by
        if object_data:
            cluster_journal_entry.object_data = object_data
        if full_acl_update:
            cluster_journal_entry.full_acl_update = full_acl_update
        if full_index_update:
            cluster_journal_entry.full_index_update = full_index_update
        if acl_journal:
            cluster_journal_entry.add_acl_journal(acl_journal)
        if index_journal:
            cluster_journal_entry.add_index_journal(index_journal)
        if action == "rename":
            cluster_journal_entry.add_action(action=action,
                                        old_object_id=old_object_id.full_oid,
                                        new_object_id=new_object_id.full_oid)
        else:
            cluster_journal_entry.add_action(action=action)
        if not wait_for_write:
            try:
                cluster_journal_entry.commit()
            except Exception as e:
                log_msg = _("Failed to commit cluster journal entry: {object_id}: {error}", log=True)[1]
                log_msg = log_msg.format(object_id=object_id, error=e)
                config.logger.critical(log_msg)
                return (None, None)
            multiprocessing.cluster_out_event.set()
            return (None, None)
        object_event = cluster_journal_entry.add_object_event(timestamp)
        object_event.open()
        try:
            cluster_journal_entry.commit()
        except Exception as e:
            log_msg = _("Failed to commit cluster journal entry: {object_id}: {error}", log=True)[1]
            log_msg = log_msg.format(object_id=object_id, error=e)
            config.logger.critical(log_msg)
            return (None, None)
    finally:
        cluster_journal_entry.release()

    multiprocessing.cluster_out_event.set()
    return (object_event, timestamp)

def cluster_sync_state(state_id, expiry, timeout=30):
    """ Hand a short lived state to the other nodes and wait.

    Waiting is the point: the browser may come back to any node for the
    second half of a WebAuthn flow, so the state has to be there before
    we answer the first half.

    No event means there is nobody to wait for -- a single node setup,
    or a two node setup with the peer down. Every caller of
    cluster_sync_object() checks the same way.

    A timeout is not fatal on purpose. The state is written locally
    either way, and refusing the login because one node was slow would
    be worse than the flow it protects: the browser most likely comes
    back here anyway.
    """
    cluster_event, \
    timestamp = cluster_sync_object(action="state_sync",
                                    state_id=state_id,
                                    expiry=expiry)
    if not cluster_event:
        return
    log_msg = _("Waiting for cluster state event: {state_id} ({timestamp})", log=True)[1]
    log_msg = log_msg.format(state_id=state_id, timestamp=timestamp)
    config.logger.debug(log_msg)
    try:
        cluster_event.wait(timeout=timeout)
    except TimeoutReached:
        log_msg = _("Timeout waiting for cluster state sync: {state_id} ({timestamp})", log=True)[1]
        log_msg = log_msg.format(state_id=state_id, timestamp=timestamp)
        config.logger.warning(log_msg)
    else:
        log_msg = _("Got cluster state event: {state_id} ({timestamp})", log=True)[1]
        log_msg = log_msg.format(state_id=state_id, timestamp=timestamp)
        config.logger.debug(log_msg)
    finally:
        cluster_event.unlink()

def cluster_sync_state_delete(state_id):
    """ Tell the other nodes a state is spent.

    The counterpart of cluster_sync_state(), and the reason a state can
    be consumed exactly once: the copies the sync put on the other
    nodes would otherwise sit there until they expire, and the same
    answer replayed against one of them would be accepted a second
    time.

    Does not wait. See the state_delete branch in cluster_sync_object()
    for why.
    """
    cluster_sync_object(action="state_delete", state_id=state_id)

def add_cluster_state(shared_dict, state_id, state_data, expiry, timeout=30):
    """ Store a short-lived state here and hand it to the other nodes.

    The one way in for every state the states sync carries. Besides what
    the caller gives, the state gets the moment it runs out, as
    ``state_expires``: only a redis backed cache can tell how long a key
    has left, and a node coming up has to be told that for every state
    it takes over -- see get_states_snapshot(). A key of its own because
    tiqr_auth_results has an ``expiry`` already, which is the
    challenge's.

    Waits for the other nodes, see cluster_sync_state(). """
    state_data = dict(state_data)
    state_data['state_expires'] = time.time() + expiry
    shared_dict.add(key=state_id, value=state_data, expire=expiry)
    cluster_sync_state(state_id=state_id, expiry=expiry, timeout=timeout)

def get_states_snapshot():
    """ Every short-lived state this node holds, with the time it has left.

    For a node that is coming up: the states sync hands a state only to
    the nodes online at the time and forgets it once they have it, so a
    node that joins later would never see the ones still running -- and
    the browser that started a WebAuthn or tiqr flow elsewhere may well
    finish it there. See ClusterClient.sync_states(), which fetches this
    during the initial sync.

    The time left is worked out here, on this node's clock, and handed
    on as seconds: the node taking it over never compares its clock with
    ours.
    """
    now = time.time()
    states = {}
    for shared_dict_name in SUPPORTED_STATE_DICTS:
        shared_dict = getattr(multiprocessing, shared_dict_name, None)
        if shared_dict is None:
            continue
        for state_id, state_data in shared_dict.items():
            try:
                expires = float(state_data['state_expires'])
            except (KeyError, TypeError, ValueError):
                # Made before states carried their expiry. How long it
                # has left is unknown, and it runs out within minutes
                # anyway.
                continue
            ttl = int(expires - now)
            if ttl <= 0:
                continue
            states[state_id] = {'data': state_data, 'ttl': ttl}
    return states

def calc_node_vote():
    """ The vote of this node in a master node election.

    A vote of zero means "do not elect me", and that answer is not free:
    a peer that gets it from the master takes the master out of the tally
    and is then the only candidate left, so it elects itself and stamps
    its own sync file with the current time. From that moment its vote is
    the newest in the cluster and the master loses every election that
    follows. One zero is enough to hand the master role away for good.
    """
    node_name = config.host_data['name']
    # Read once and looked at twice: whether we are in it, and whether it
    # says anything at all.
    sync_done = list(multiprocessing.master_sync_done)
    node_in_sync = node_name in sync_done
    if not node_in_sync and not sync_done:
        # An empty list is the one answer that cannot be trusted, because
        # a read of a shared list cannot fail out loud: RedisList.list()
        # turns every error into an empty list, which reads exactly like
        # "nobody has synced". So a single read that did not get through --
        # redis busy under a bulk write, a connection gone -- used to be
        # answered with a zero.
        #
        # Only an empty list, and only for a node that has a sync file: a
        # node that really has not synced yet has no sync file either, it
        # is removed when the daemon starts, and a node that is mid-sync
        # reads a list that at least holds the master. So this rescues the
        # case where the list said nothing although it must have said
        # something, and leaves every real "not in sync" alone.
        if os.path.exists(config.node_sync_file):
            node_in_sync = True
            log_msg = _("Standing for master node although the sync list came back empty: {node}", log=True)[1]
            log_msg = log_msg.format(node=node_name)
            config.logger.warning(log_msg)
    if not node_in_sync:
        return {'revision': 1, 'vote': 0}
    result = backend.search(object_type="node",
                            attribute="name",
                            value=node_name,
                            return_type="instance")
    if not result:
        log_msg = _("Not standing for master node: cannot find own node object: {node}", log=True)[1]
        log_msg = log_msg.format(node=node_name)
        config.logger.warning(log_msg)
        return {'revision': 1, 'vote': 0}
    node = result[0]
    return node.get_node_vote()

def entry_lock(write=True, timeout=None):
    """ Decorator to handle entry lock. """
    def wrapper(f):
        @wraps(f)
        def wrapped(self, *f_args, **f_kwargs):
            self.lock(write=write)
            # Call given class method.
            try:
                result = f(self, *f_args, **f_kwargs)
            finally:
                self.release()
            return result
        return wrapped
    return wrapper

class ClusterEntry(object):
    """ Cluster entry base class. """
    def __init__(self, journal_dir, journal_id, _lock_type=None, epoch=None, **kwargs):
        self._lock = None
        self._lock_type = _lock_type
        self.journal_id = str(journal_id)
        self.logger = config.logger
        self.journal_dir = journal_dir
        # The object type this entry was sorted under, filled in by
        # whoever read the journal. Only the reading of the journal knows
        # it without opening a file, and it is what says where one block
        # of entries ends and the next begins.
        self.sort_object_type = None
        self.entry_dir = os.path.join(journal_dir, self.journal_id)
        self.commit_file = os.path.join(self.entry_dir, "ready")

        self.actions_file = os.path.join(self.entry_dir, "action")
        self.timestamp_file = os.path.join(self.entry_dir, "timestamp")
        self.object_id_file = os.path.join(self.entry_dir, "object_id")
        self.object_type_file = os.path.join(self.entry_dir, "object_type")
        self.object_uuid_file = os.path.join(self.entry_dir, "object_uuid")
        self.index_journal_file = os.path.join(self.entry_dir, "index_journal")
        self.acl_journal_file = os.path.join(self.entry_dir, "acl_journal")
        self.full_acl_update_file = os.path.join(self.entry_dir, "full_acl_update")
        self.full_index_update_file = os.path.join(self.entry_dir, "full_index_update")
        self.trash_id_file = os.path.join(self.entry_dir, "trash_id")
        self.deleted_by_file = os.path.join(self.entry_dir, "deleted_by")
        self.object_data_file = os.path.join(self.entry_dir, "object_data")

        # Epoch pins nodes_dir/failed_nodes_dir paths to one entry generation.
        # Why: an entry dir can be renamed (superseded by a delete) and then a
        # new entry created at the same path. A worker still holding a
        # reference to the old entry would otherwise write add_node markers
        # into the new entry's nodes dir and silently mark the new delete as
        # "already propagated" -- losing the delete.
        if epoch is None:
            epoch = self.find_epoch()
        self._epoch = epoch

    def find_epoch(self):
        """ The epoch of an entry that is there already.

        The mtime of the timestamp file, if a nodes dir of it exists.
        Else the newest nodes dir: the mtime lost its nanoseconds when
        the spool was restored from a backup (whole seconds), the entry
        looked for nodes.<seconds>, never found a node done and was
        sent again and again, with the load of it (2026-11-27). A new
        entry at the same path, which the epoch is for, comes with
        nodes dirs of its own. Without any, the mtime as before.
        """
        try:
            mtime_epoch = os.stat(self.timestamp_file).st_mtime_ns
        except (FileNotFoundError, NotADirectoryError):
            mtime_epoch = None
        epochs = []
        for x_dir in glob.glob(os.path.join(self.entry_dir, "nodes.*")):
            try:
                epochs.append(int(os.path.basename(x_dir).split(".", 1)[1]))
            except ValueError:
                continue
        if mtime_epoch is not None and mtime_epoch in epochs:
            return mtime_epoch
        if epochs:
            return max(epochs)
        return mtime_epoch

    @property
    def nodes_dir(self):
        if self._epoch is None:
            return os.path.join(self.entry_dir, "nodes")
        return os.path.join(self.entry_dir, f"nodes.{self._epoch}")

    @property
    def failed_nodes_dir(self):
        if self._epoch is None:
            return os.path.join(self.entry_dir, "failed_nodes")
        return os.path.join(self.entry_dir, f"failed_nodes.{self._epoch}")

    def lock(self, write=False):
        if self._lock:
            return
        self._lock = locking.acquire_lock(lock_type=self._lock_type,
                                        lock_id=self.journal_id,
                                        write=write)
        if not os.path.exists(self.entry_dir):
            msg = _("Entry deleted while waiting for lock: {journal_id}")
            msg = msg.format(journal_id=self.journal_id)
            self.release()
            raise ObjectDeleted(msg)
        return self._lock

    def release(self):
        if not self._lock:
            return
        try:
            self._lock.release_lock()
        except Exception as e:
            log_msg = _("Failed to release cluster entry lock: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.warning(log_msg)
        self._lock = None

    @property
    #@entry_lock(write=True)
    def pid(self):
        try:
            pid = filetools.read_file(self.commit_file, compression=False)
        except FileNotFoundError:
            pid = None
        if pid:
            pid = int(pid)
        return pid

    @property
    #@entry_lock(write=False)
    def committed(self):
        if os.path.exists(path=self.commit_file):
            return True
        return False

    #@entry_lock(write=True)
    def commit(self):
        try:
            filetools.create_file(path=self.commit_file,
                                content=str(os.getpid()))
        except Exception as e:
            log_msg = _("Failed to commit cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)
        # Remove committed nodes.
        self.remove_nodes()

    #@entry_lock(write=True)
    def add_node(self, node_name):
        node_file = os.path.join(self.nodes_dir, node_name)
        try:
            filetools.create_file(path=node_file, content=str(time.time()))
        except FileNotFoundError as err:
            raise ObjectDeleted() from err
        except Exception as e:
            log_msg = _("Failed to add node to cluster entry: {node}: {error}", log=True)[1]
            log_msg = log_msg.format(node=node_name, error=e)
            self.logger.critical(log_msg)

    #@entry_lock(write=False)
    def remove_nodes(self):
        nodes_files = sorted(glob.glob(self.nodes_dir + "/*"))
        for node_file in nodes_files:
            node_name = os.path.basename(node_file)
            try:
                os.remove(node_file)
            except FileNotFoundError:
                pass
            except Exception as e:
                log_msg = _("Failed to remove node from cluster entry: {node}: {error}", log=True)[1]
                log_msg = log_msg.format(node=node_name, error=e)
                self.logger.critical(log_msg)

    #@entry_lock(write=False)
    def get_nodes(self):
        nodes = []
        nodes_files = sorted(glob.glob(self.nodes_dir + "/*"))
        for node_file in nodes_files:
            node_name = os.path.basename(node_file)
            nodes.append(node_name)
        file_glob = f"{self.actions_file}*"
        actions_files = sorted(glob.glob(file_glob))
        actions_file_re = re.compile(f'^{self.actions_file}.[0-9]*$')
        done_nodes = list(nodes)
        processed_nodes = []
        for x_file in actions_files:
            if len(processed_nodes) == len(nodes):
                break
            if not actions_file_re.match(x_file):
                continue
            for node in nodes:
                x_node_file = f"{x_file}.{node}"
                if os.path.exists(x_node_file):
                    continue
                try:
                    done_nodes.remove(node)
                except ValueError:
                    pass
                if node in processed_nodes:
                    continue
                processed_nodes.append(node)
        file_glob = f"{self.index_journal_file}*"
        index_journal_files = sorted(glob.glob(file_glob))
        journal_file_re = re.compile(f'^{self.index_journal_file}.[0-9]*$')
        done_nodes = list(nodes)
        processed_nodes = []
        for x_file in index_journal_files:
            if len(processed_nodes) == len(nodes):
                break
            if not journal_file_re.match(x_file):
                continue
            for node in nodes:
                x_node_file = f"{x_file}.{node}"
                if os.path.exists(x_node_file):
                    continue
                try:
                    done_nodes.remove(node)
                except ValueError:
                    pass
                if node in processed_nodes:
                    continue
                processed_nodes.append(node)
        file_glob = f"{self.acl_journal_file}*"
        acl_journal_files = sorted(glob.glob(file_glob))
        journal_file_re = re.compile(f'^{self.acl_journal_file}.[0-9]*$')
        processed_nodes = []
        for x_file in acl_journal_files:
            if len(processed_nodes) == len(nodes):
                break
            if not journal_file_re.match(x_file):
                continue
            for node in nodes:
                x_node_file = f"{x_file}.{node}"
                if os.path.exists(x_node_file):
                    continue
                try:
                    done_nodes.remove(node)
                except ValueError:
                    pass
                if node in processed_nodes:
                    continue
                processed_nodes.append(node)
        return done_nodes

    #@entry_lock(write=True)
    def add_failed_node(self, node_name):
        node_file = os.path.join(self.failed_nodes_dir, node_name)
        try:
            filetools.create_file(path=node_file, content=str(time.time()))
        except Exception as e:
            log_msg = _("Failed to add failed node to cluster entry: {node}: {error}", log=True)[1]
            log_msg = log_msg.format(node=node_name, error=e)
            self.logger.critical(log_msg)

    #@entry_lock(write=False)
    def get_failed_nodes(self):
        nodes = []
        for node_file in sorted(glob.glob(self.failed_nodes_dir + "/*")):
            node_name = os.path.basename(node_file)
            nodes.append(node_name)
        return nodes

    @entry_lock(write=True)
    def delete(self):
        object_id = self.object_id
        if not object_id:
            object_id = self.trash_id
        random_part = stuff.gen_secret(len=8)
        entry_del_dir = f"{self.entry_dir}-{random_part}.deleting"
        try:
            os.rename(self.entry_dir, entry_del_dir)
        except FileNotFoundError:
            return
        except Exception as e:
            log_msg = _("Failed to rename cluster entry dir: {dir}: {error}", log=True)[1]
            log_msg = log_msg.format(dir=self.entry_dir, error=e)
            self.logger.critical(log_msg)
            return
        # Run rmtree in background thread to avoid blocking the journal loop.
        def _rmtree(path):
            try:
                shutil.rmtree(path)
            except FileNotFoundError:
                pass
            except Exception as e:
                pass
        multiprocessing.start_thread(name="cluster-entry-delete",
                                    target=_rmtree,
                                    target_args=(entry_del_dir,),
                                    daemon=True)
        log_msg = _("Deleted cluster entry: {object_id}", log=True)[1]
        log_msg = log_msg.format(object_id=object_id)
        self.logger.debug(log_msg)

class ClusterJournalEntry(ClusterEntry):
    """ Cluster journal entry. """
    def __init__(self, journal_id, journal_dir, timestamp=None,
        object_uuid=None, epoch=None):
        # A reader passes the epoch it saw and gets the generation of the
        # entry it was looking at; without one it reads the generation
        # that is there now. A writer passes the timestamp, which is the
        # generation it is making.
        if timestamp is not None:
            epoch = timestamp
        super().__init__(journal_dir=journal_dir,
                                                journal_id=journal_id,
                                                _lock_type=JOURNAL_LOCK_TYPE,
                                                epoch=epoch)
        if timestamp or object_uuid:
            # Dir creation runs before the entry lock is acquired, so a
            # concurrent supersede (rename of entry_dir) can race us and
            # cause FileNotFoundError mid-sequence. Retry a few times and
            # surface ObjectDeleted so cluster_sync_object's construct/lock
            # loop re-enters cleanly.
            for _ in range(5):
                try:
                    filetools.create_dir(self.entry_dir)
                except FileExistsError:
                    pass
                try:
                    filetools.create_dir(self.nodes_dir)
                except FileExistsError:
                    pass
                except FileNotFoundError:
                    continue
                try:
                    filetools.create_dir(self.failed_nodes_dir)
                except FileExistsError:
                    pass
                except FileNotFoundError:
                    continue
                break
            else:
                raise ObjectDeleted()

        if timestamp is not None:
            self.timestamp = timestamp
        if object_uuid is not None:
            self.object_uuid = object_uuid

    def __str__(self):
        #x = os.path.getmtime(self.commit_file)
        #return x
        return self.journal_id

    def __repr__(self):
        # We need a string when object is used as dict key!
        return self.__str__()

    def __hash__(self):
        return hash(self.__str__())

    def __eq__(self, other):
        if self.object_uuid:
            return self.object_uuid == other.object_uuid
        return self.object_id == other.object_id

    def __ne__(self, other):
        if self.object_uuid:
            return self.object_uuid != other.object_uuid
        return self.object_id != other.object_id

    def __lt__(self, other):
        return self.__str__() < other.__str__()

    def __gt__(self, other):
        return self.__str__() > other.__str__()

    def add_object_event(self, timestamp):
        object_event_name = f"/cluster_journal_{timestamp}"
        object_event = multiprocessing.Event(object_event_name)
        event_file = f"{self.entry_dir}/{timestamp}.event"
        try:
            filetools.create_file(path=event_file,
                                content=str(timestamp))
        except Exception as e:
            log_msg = _("Failed to add index event to cluster entry: {timestamp}: {error}", log=True)[1]
            log_msg = log_msg.format(timestamp=timestamp, error=e)
            self.logger.critical(log_msg)
        return object_event

    def get_object_events(self):
        events = []
        event_files = sorted(glob.glob(self.entry_dir + "/[0-9]*.event"))
        for x_file in event_files:
            event_id = os.path.basename(x_file)
            event_id = event_id.split(".")[0]
            object_event_name = f"/cluster_journal_{event_id}"
            object_event = multiprocessing.Event(object_event_name)
            events.append(object_event)
        return events

    @property
    #@entry_lock(write=False)
    def timestamp(self):
        try:
            timestamp = os.stat(self.timestamp_file).st_mtime_ns
        except FileNotFoundError:
            timestamp = 0
        except Exception as e:
            timestamp = 0
            log_msg = _("Failed to read timestamp from cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)
        return timestamp

    @timestamp.setter
    def timestamp(self, timestamp):
        try:
            if not os.path.exists(self.timestamp_file):
                filetools.touch(self.timestamp_file)
        except FileNotFoundError as err:
            raise ObjectDeleted() from err
        except Exception as e:
            log_msg = _("Failed to add timestamp to cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)
        else:
            os.utime(self.timestamp_file, ns=(timestamp, timestamp))

    @property
    #@entry_lock(write=False)
    def object_id(self):
        try:
            object_id = filetools.read_file(self.object_id_file,
                                            compression=False)
        except FileNotFoundError:
            object_id = None
        except Exception as e:
            object_id = None
            log_msg = _("Failed to read object ID from cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)
        return object_id

    @object_id.setter
    def object_id(self, object_id):
        try:
            filetools.create_file(path=self.object_id_file,
                                    content=object_id.full_oid)
        except Exception as e:
            log_msg = _("Failed to add object ID to cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)

    @property
    #@entry_lock(write=False)
    def object_type(self):
        try:
            object_type = filetools.read_file(self.object_type_file,
                                            compression=False)
        except FileNotFoundError:
            object_type = None
        except Exception as e:
            object_type = None
            log_msg = _("Failed to read object type from cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)
        return object_type

    @object_type.setter
    def object_type(self, object_type):
        try:
            filetools.create_file(path=self.object_type_file,
                                    content=object_type)
        except Exception as e:
            log_msg = _("Failed to add object type to cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)

    @property
    #@entry_lock(write=False)
    def object_uuid(self):
        try:
            object_uuid = filetools.read_file(self.object_uuid_file,
                                            compression=False)
        except FileNotFoundError:
            object_uuid = None
        except Exception as e:
            object_uuid = None
            log_msg = _("Failed to read object UUID from cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)
        return object_uuid

    @object_uuid.setter
    def object_uuid(self, object_uuid):
        try:
            filetools.create_file(path=self.object_uuid_file,
                                    content=object_uuid)
        except FileNotFoundError as err:
            raise ObjectDeleted() from err
        except Exception as e:
            log_msg = _("Failed to add object UUID to cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)

    def get_actions(self, node_name=None):
        actions = {}
        file_glob = f"{self.actions_file}*"
        actions_files = sorted(glob.glob(file_glob))
        action_file_re = re.compile(f'^{self.actions_file}.[0-9]*$')
        for x_file in actions_files:
            if not action_file_re.match(x_file):
                continue
            if node_name:
                x_node_file = f"{x_file}.{node_name}"
                if os.path.exists(x_node_file):
                    continue
            try:
                action_data = filetools.read_file(x_file, compression=False)
            except FileNotFoundError:
                continue
            except Exception as e:
                log_msg = _("Failed to read index journal from cluster entry: {journal_id}: {error}", log=True)[1]
                log_msg = log_msg.format(journal_id=self.journal_id, error=e)
                self.logger.critical(log_msg)
                continue
            action_data = json.loads(action_data)
            action = action_data['action']
            action_kwargs = action_data['kwargs']
            if node_name:
                def action_committer():
                    try:
                        filetools.touch(x_node_file)
                    except FileNotFoundError as err:
                        # Entry dir was renamed away by a concurrent
                        # supersede (delete superseding a prior write).
                        raise ObjectDeleted() from err
                actions[action] = {
                                    'kwargs'    : action_kwargs,
                                    'committer' : action_committer,
                                }
            else:
                actions[action] = action
        return actions

    def add_action(self, action, **kwargs):
        action_data = {
                        'action'    : action,
                        'kwargs'    : kwargs,
                    }
        action_data = json.dumps(action_data)
        action_file = f"{self.actions_file}.{time.time_ns()}"
        try:
            filetools.create_file(path=action_file, content=action_data)
        except Exception as e:
            log_msg = _("Failed to add action to cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)

    def get_index_journal(self, node_name):
        commit_files = []
        index_journal = []
        file_glob = f"{self.index_journal_file}*"
        index_journal_files = sorted(glob.glob(file_glob))
        journal_file_re = re.compile(f'^{self.index_journal_file}.[0-9]*$')
        for x_file in index_journal_files:
            if not journal_file_re.match(x_file):
                continue
            x_node_file = f"{x_file}.{node_name}"
            if os.path.exists(x_node_file):
                continue
            try:
                x_journal = filetools.read_file(x_file, compression=False)
            except FileNotFoundError:
                continue
            except Exception as e:
                log_msg = _("Failed to read index journal from cluster entry: {journal_id}: {error}", log=True)[1]
                log_msg = log_msg.format(journal_id=self.journal_id, error=e)
                self.logger.critical(log_msg)
                continue
            x_journal = json.loads(x_journal)
            index_journal += x_journal
            commit_files.append(x_node_file)
        def journal_committer():
            for x in commit_files:
                try:
                    filetools.touch(x)
                except FileNotFoundError as err:
                    raise ObjectDeleted() from err
        return journal_committer, index_journal

    def add_index_journal(self, index_journal):
        index_journal = json.dumps(index_journal)
        index_journal_file = f"{self.index_journal_file}.{time.time_ns()}"
        try:
            filetools.create_file(path=index_journal_file,
                                content=index_journal)
        except Exception as e:
            log_msg = _("Failed to add index journal to cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)

    def get_acl_journal(self, node_name):
        commit_files = []
        acl_journal = []
        file_glob = f"{self.acl_journal_file}*"
        acl_journal_files = sorted(glob.glob(file_glob))
        journal_file_re = re.compile(f'^{self.acl_journal_file}.[0-9]*$')
        for x_file in acl_journal_files:
            if not journal_file_re.match(x_file):
                continue
            x_node_file = f"{x_file}.{node_name}"
            if os.path.exists(x_node_file):
                continue
            try:
                x_journal = filetools.read_file(x_file, compression=False)
            except FileNotFoundError:
                continue
            except Exception as e:
                log_msg = _("Failed to read ACL journal from cluster entry: {journal_id}: {error}", log=True)[1]
                log_msg = log_msg.format(journal_id=self.journal_id, error=e)
                self.logger.critical(log_msg)
                continue
            x_journal = json.loads(x_journal)
            acl_journal += x_journal
            commit_files.append(x_node_file)
        def journal_committer():
            for x in commit_files:
                try:
                    filetools.touch(x)
                except FileNotFoundError as err:
                    raise ObjectDeleted() from err
        return journal_committer, acl_journal

    def add_acl_journal(self, acl_journal):
        acl_journal = json.dumps(acl_journal)
        acl_journal_file = f"{self.acl_journal_file}.{time.time_ns()}"
        try:
            filetools.create_file(path=acl_journal_file,
                                content=acl_journal)
        except Exception as e:
            log_msg = _("Failed to add ACL journal to cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)

    @property
    #@entry_lock(write=False)
    def trash_id(self):
        try:
            trash_id = filetools.read_file(self.trash_id_file,
                                            compression=False)
        except FileNotFoundError:
            trash_id = None
        except Exception as e:
            trash_id = None
            log_msg = _("Failed to read trash ID from cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)
        return trash_id

    @trash_id.setter
    def trash_id(self, trash_id):
        try:
            filetools.create_file(path=self.trash_id_file,
                                    content=trash_id)
        except Exception as e:
            log_msg = _("Failed to add trash ID to cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)

    @property
    def deleted_by(self):
        try:
            deleted_by = filetools.read_file(self.deleted_by_file,
                                            compression=False)
        except FileNotFoundError:
            deleted_by = None
        except Exception as e:
            deleted_by = None
            log_msg = _("Failed to read trash deleted by from cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)
        return deleted_by

    @deleted_by.setter
    def deleted_by(self, deleted_by):
        try:
            filetools.create_file(path=self.deleted_by_file,
                                    content=deleted_by)
        except Exception as e:
            log_msg = _("Failed to add trash deleted by to cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)

    @property
    #@entry_lock(write=False)
    def object_data(self):
        try:
            object_data = filetools.read_file(self.object_data_file,
                                            compression=False)
        except FileNotFoundError:
            object_data = None
        except Exception as e:
            object_data = None
            log_msg = _("Failed to read object data from cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)
        return object_data

    @object_data.setter
    def object_data(self, object_data):
        try:
            filetools.create_file(path=self.object_data_file,
                                    content=str(object_data))
        except Exception as e:
            log_msg = _("Failed to add object data to cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)

    @property
    #@entry_lock(write=False)
    def full_acl_update(self):
        try:
            full_acl_update = bool(filetools.read_file(self.full_acl_update_file,
                                                    compression=False))
        except FileNotFoundError:
            full_acl_update = False
        except Exception as e:
            full_acl_update = False
            log_msg = _("Failed to read full acl update data from cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)
        return full_acl_update

    @full_acl_update.setter
    def full_acl_update(self, full_acl_update):
        try:
            filetools.create_file(path=self.full_acl_update_file,
                                content=str(full_acl_update))
        except Exception as e:
            log_msg = _("Failed to add full acl update data to cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)

    @property
    #@entry_lock(write=False)
    def full_index_update(self):
        try:
            full_index_update = bool(filetools.read_file(self.full_index_update_file,
                                                    compression=False))
        except FileNotFoundError:
            full_index_update = False
        except Exception as e:
            full_index_update = False
            log_msg = _("Failed to read full index update data from cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)
        return full_index_update

    @full_index_update.setter
    def full_index_update(self, full_index_update):
        try:
            filetools.create_file(path=self.full_index_update_file,
                                content=str(full_index_update))
        except Exception as e:
            log_msg = _("Failed to add full index update data to cluster entry: {journal_id}: {error}", log=True)[1]
            log_msg = log_msg.format(journal_id=self.journal_id, error=e)
            self.logger.critical(log_msg)

class ClusterDaemon(OTPmeDaemon):
    """ ClusterDaemon. """
    def __init__(self, *args, **kwargs):
        self.node_conn = None
        self.node_name = None
        self.conn_event = None
        self.node_offline = False
        self.node_sync_set = False
        self.node_check_connections = {}
        self.node_write_connections = {}
        self.node_sessions_connections = {}
        self.node_last_used_connections = {}
        self.node_states_sync_connections = {}
        self.lock_proc_event = None
        self.cluster_comm_child = None
        self.two_node_handler_child = None
        self.interprocess_comm_child = None
        self.cluster_in_journal_child = None
        self.node_disabled_child = None
        self.member_nodes = []
        self.online_nodes = []
        self.min_written_nodes = 3
        self.processed_journal_entries = {}
        # The processes that write objects to one peer, in the process that
        # holds that peer's write connection. Empty everywhere else, and
        # then the entries are written by that process itself.
        self.object_workers = []
        self.object_worker_count = 0
        self.object_work_queue = None
        self.object_result_queue = None
        self.object_block_counter = 0
        # When each of the messages about a lasting state was last said.
        self.repeated_logs = {}
        self.preferred_master_node_set = False
        self.last_nsscache_sync = 0
        self.nsscache_sync = multiprocessing.get_bool("otpme-nsscache-sync",
                                                    random_name=False,
                                                    init=False)
        super().__init__(*args, **kwargs)

    def log_due(self, log_id):
        """ Whether a message about a lasting state may be said again.

        Asked before the message is built where building it costs something
        (e.g. counting what is in the journal).
        """
        last = self.repeated_logs.get(log_id, 0)
        return time.time() - last >= REPEAT_LOG_INTERVAL

    def log_lasting(self, log_id, log_msg):
        """ Say something that lasts, now and then instead of constantly.

        These messages sit in loops that come round several times a second
        and describe a state that does not go away by itself: saying it
        every time buries it, saying it once loses it.
        """
        if not self.log_due(log_id):
            return False
        self.repeated_logs[log_id] = time.time()
        self.logger.warning(log_msg)
        return True

    def forget_lasting_log(self, log_id):
        """ The state is over, so say it again when it comes back. """
        return self.repeated_logs.pop(log_id, None) is not None

    def signal_handler(self, _signal, frame):
        """ Exit on signal. """
        if _signal != 15:
            if _signal != 2:
                return
        # Act only on our own PID.
        if os.getpid() != self.pid:
            return
        log_msg = _("Received {signal_name}.", log=True)[1]
        log_msg = log_msg.format(signal_name=stuff.get_signal_name(_signal))
        self.logger.info(log_msg)
        if config.start_freeradius:
            self.stop_freeradius()
        self.close_childs()
        multiprocessing.cleanup()
        try:
            self.nsscache_sync.close()
        except Exception as e:
            log_msg = _("Failed to close shared bool: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)
        # Our queues are closed now, so we go, whatever the signal. The
        # base class acts on SIGTERM only, and on SIGINT (Ctrl+C in the
        # foreground) we went back to receive on a closed queue.
        self.close()
        os._exit(0)

    @property
    def member_candidate(self):
        try:
            member_candidate = multiprocessing.member_candidates[self.node_name]
        except KeyError:
            member_candidate = False
        return member_candidate

    @member_candidate.setter
    def member_candidate(self, value):
        multiprocessing.member_candidates[self.node_name] = value

    def node_disabled_check(self):
        if config.master_node:
            return
        if config.master_failover:
            return
        try:
            master_node_conn = connections.get("clusterd",
                                            timeout=3,
                                            connect_timeout=1,
                                            auto_auth=False,
                                            quiet_autoconnect=True,
                                            compress_request=False)
        except MASTER_CONNECT_FAILURES:
            # The master is not there or switches: asked again later.
            pass
        except Exception as e:
            # Anything else is a bug and was never seen: the host auth
            # that went out without a session key, and the node did not
            # come back after it was enabled (2026-11-27).
            log_msg = _("Failed to ask the master node whether we are disabled: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
        else:
            try:
                master_node_conn.authenticate()
            except HostDisabled:
                # Stop ldapd.
                self.stop_ldapd()
                self.disable_node()
            except MASTER_CONNECT_FAILURES:
                pass
            except Exception as e:
                # The host auth is done in authenticate() now: it must
                # not end the start of the cluster processes either.
                log_msg = _("Failed to ask the master node whether we are disabled: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
            finally:
                master_node_conn.close()

    def handle_childs(self, reload=False):
        """ Start child processes childs. """
        if self.node_disabled:
            if config.two_node_setup:
                # Wakeup two node handler to notice node disabled status.
                multiprocessing.two_node_setup_event.set()
                multiprocessing.two_node_setup_event.close()
            if self.cluster_in_journal_child:
                if self.cluster_in_journal_child.is_alive():
                    self.cluster_in_journal_child.terminate()
                self.cluster_in_journal_child.join()
                self.cluster_in_journal_child = None
                log_msg = _("Stopped cluster process: Cluster in-journal: Node disabled", log=True)[1]
                self.logger.warning(log_msg)
            if self.cluster_comm_child:
                if self.cluster_comm_child.is_alive():
                    self.cluster_comm_child.terminate()
                self.cluster_comm_child.join()
                self.cluster_comm_child = None
                log_msg = _("Stopped cluster process: Cluster communication: Node disabled", log=True)[1]
                self.logger.warning(log_msg)
            if self.interprocess_comm_child:
                # Wakeup interprocess comm process.
                multiprocessing.cluster_out_event.set()
                multiprocessing.cluster_out_event.close()
                if self.interprocess_comm_child.is_alive():
                    self.interprocess_comm_child.terminate()
                self.interprocess_comm_child.join()
                self.interprocess_comm_child = None
                log_msg = _("Stopped cluster process: Cluster IPC: Node disabled", log=True)[1]
                self.logger.warning(log_msg)
            if config.start_freeradius:
                self.stop_freeradius()
            if self.node_disabled_child:
                if not self.node_disabled_child.is_alive():
                    self.node_disabled_child.join()
                    self.node_disabled_child = None
            if not self.node_disabled_child:
                self.node_disabled_child = multiprocessing.start_process(name=self.name,
                                                    target=self.start_node_disabled_check)
            return

        start_interprocess = True
        if self.interprocess_comm_child:
            if self.interprocess_comm_child.is_alive():
                start_interprocess = False
        start_cluster_comm = True
        if self.cluster_comm_child:
            if self.cluster_comm_child.is_alive():
                start_cluster_comm = False
        start_in_journal = True
        if self.cluster_in_journal_child:
            if self.cluster_in_journal_child.is_alive():
                start_in_journal = False

        log_start_message = False
        if start_interprocess:
            log_start_message = True
        if start_cluster_comm:
            log_start_message = True
        if start_in_journal:
            log_start_message = True

        if self.node_disabled_child:
            if self.node_disabled_child.is_alive():
                self.node_disabled_child.terminate()
            self.node_disabled_child.join()
            self.node_disabled_child = None

        if log_start_message:
            log_msg = _("Starting cluster communication...", log=True)[1]
            self.logger.info(log_msg)

        # Check if node is disabled on master node.
        self.node_disabled_check()

        # Interprocess communication.
        if start_interprocess:
            self.interprocess_comm_child = multiprocessing.start_process(name=self.name,
                                                    target=self.start_interprocess_comm)
        # Start cluster communication.
        if start_cluster_comm:
            self.cluster_comm_child = multiprocessing.start_process(name=self.name,
                                            target=self.start_cluster_communication,
                                            hard_exit=True,
                                            target_kwargs={'reload':reload})
        # Start in-journal handler.
        if start_in_journal:
            self.cluster_in_journal_child = multiprocessing.start_process(name=self.name,
                                                    target=self.start_in_journal_handler)

    def close_childs(self):
        """ Stop cluster communication childs. """
        log_stop_message = False
        if self.interprocess_comm_child:
            log_stop_message = True
        if self.cluster_comm_child:
            log_stop_message = True
        if self.cluster_in_journal_child:
            log_stop_message = True
        if self.two_node_handler_child:
            log_stop_message = True
        if self.node_disabled_child:
            log_stop_message = True
        if log_stop_message:
            log_msg = _("Stopping cluster communication...", log=True)[1]
            self.logger.info(log_msg)
        if self.interprocess_comm_child:
            try:
                self.interprocess_comm_child.terminate()
                self.interprocess_comm_child.join()
            except Exception as e:
                log_msg = _("Failed to stop cluster IPC child: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
        if self.cluster_comm_child:
            try:
                self.cluster_comm_child.terminate()
                self.cluster_comm_child.join()
            except Exception as e:
                log_msg = _("Failed to stop cluster communication child: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
        if self.cluster_in_journal_child:
            try:
                self.cluster_in_journal_child.terminate()
                self.cluster_in_journal_child.join()
            except Exception as e:
                log_msg = _("Failed to stop cluster in-journal child: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
        if self.two_node_handler_child:
            try:
                self.two_node_handler_child.terminate()
                self.two_node_handler_child.join()
            except Exception as e:
                log_msg = _("Failed to stop two node child: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
        if self.node_disabled_child:
            try:
                self.node_disabled_child.terminate()
                self.node_disabled_child.join()
            except Exception as e:
                log_msg = _("Failed to stop node disabled child: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)

    def exit_child(self):
        # Wakeup main process to handle childs.
        self.comm_handler.send("clusterd", command="handle_childs")
        multiprocessing.cleanup()
        os._exit(0)

    def start_node_disabled_check(self):
        # Do not use connections/locks of parent process.
        multiprocessing.atfork(quiet=True)
        # Set proctitle.
        new_proctitle = f"{self.full_name} Cluster node disabled check"
        setproctitle.setproctitle(new_proctitle)
        last_error = None
        while True:
            if config.daemon_shutdown:
                os._exit(0)
            try:
                clusterd_conn = connections.get("clusterd",
                                                timeout=3,
                                                auto_auth=False,
                                                quiet_autoconnect=True,
                                                compress_request=False)
            except MASTER_CONNECT_FAILURES as e:
                # Debug: this runs once a second for as long as the node
                # is disabled, and a node that is disabled refusing us is
                # what we are waiting for, not something to report.
                log_msg = _("Connection to master node failed: {e}", log=True)[1]
                log_msg = log_msg.format(e=e)
                self.logger.debug(log_msg)
                time.sleep(1)
                continue
            except Exception as e:
                # Not what a master that is away gives: see
                # node_disabled_check(). Once per new message, this runs
                # once a second.
                if str(e) != last_error:
                    last_error = str(e)
                    log_msg = _("Failed to ask the master node whether we are disabled: {error}", log=True)[1]
                    log_msg = log_msg.format(error=e)
                    self.logger.critical(log_msg)
                time.sleep(1)
                continue
            # Check if node is disabled.
            try:
                clusterd_conn.authenticate()
            except HostDisabled as e:
                # A clean answer: an error that comes again is new.
                last_error = None
                time.sleep(1)
                continue
            except MASTER_CONNECT_FAILURES as e:
                log_msg = _("Connection to master node failed: {e}", log=True)[1]
                log_msg = log_msg.format(e=e)
                self.logger.debug(log_msg)
                time.sleep(1)
                continue
            except Exception as e:
                # It ended this process before, and the node waited for
                # good: nobody asked any more.
                if str(e) != last_error:
                    last_error = str(e)
                    log_msg = _("Failed to ask the master node whether we are disabled: {error}", log=True)[1]
                    log_msg = log_msg.format(error=e)
                    self.logger.critical(log_msg)
                time.sleep(1)
                continue
            else:
                log_msg = _("Node is enabled again.", log=True)[1]
                self.logger.info(log_msg)
                # If the node is enabled again we have to handle sync
                # like a newly joined node (e.g. delete objects on sync).
                filetools.touch(config.node_joined_file)
                # Enable node object.
                self.enable_node()
                # Wakeup main process to start childs.
                self.comm_handler.send("clusterd", command="handle_childs")
                os._exit(0)
            finally:
                clusterd_conn.close()

    @property
    def host_name(self):
        host_name = config.host_data['name']
        return host_name

    @property
    def host_type(self):
        host_type = config.host_data['type']
        return host_type

    def enable_node(self):
        node_uuid = config.uuid
        node = backend.get_object(uuid=node_uuid)
        # Our services have to handle requests again.
        config.service_shutdown = False
        if node.enabled:
            return
        node.acquire_lock(lock_caller="clusterd")
        try:
            # We are the node to enable. So there is no need to start our
            # services via clusterd connection. Each node says this of
            # itself, and the cluster has to go on in maintenance as
            # well: not a change somebody made to the tree.
            with maintenance.override():
                node.enable(force=True, offline=True, self_switch=True,
                            verify_acls=False, no_audit_log=True)
                node._write(cluster=False)
        finally:
            node.release_lock(lock_caller="clusterd")
        cache.clear()

    def disable_node(self):
        node_uuid = config.uuid
        node = backend.get_object(uuid=node_uuid)
        # A disabled node must not handle any request.
        config.service_shutdown = True
        if not node.enabled:
            return
        node.acquire_lock(lock_caller="clusterd")
        try:
            # We are the node to disable. So there is no need to shutdown
            # our services via clusterd connection. In maintenance as
            # well, see enable_node().
            with maintenance.override():
                node.disable(force=True, offline=True, self_switch=True,
                            verify_acls=False, no_audit_log=True)
                node._write(cluster=False)
        finally:
            node.release_lock(lock_caller="clusterd")
        cache.clear()

    @property
    def node_disabled(self):
        result = backend.search(object_type="node",
                                attribute="uuid",
                                value=config.uuid,
                                return_attributes=['enabled'])
        node_enabled = result[0]
        if node_enabled:
            return False
        return True

    def get_cluster_out_journal_trash(self):
        journal_dir = TRASH_JOURNAL_DIR
        journal_dirs = sorted(glob.glob(journal_dir + "/*"))
        journal_dirs = [d for d in journal_dirs if not d.endswith(".deleting")]
        journal_entries = []
        for x_dir in journal_dirs:
            journal_id = os.path.basename(x_dir)
            cluster_journal_entry = ClusterJournalEntry(journal_id=journal_id,
                                                        journal_dir=journal_dir)
            try:
                cluster_journal_entry.lock(write=False)
            except ObjectDeleted:
                continue
            journal_entries.append(cluster_journal_entry)
            cluster_journal_entry.release()
        return journal_entries

    def get_cluster_out_journal_sessions(self):
        journal_dir = SESSIONS_JOURNAL_DIR
        journal_dirs = sorted(glob.glob(journal_dir + "/*"))
        journal_dirs = [d for d in journal_dirs if not d.endswith(".deleting")]
        journal_entries = []
        for x_dir in journal_dirs:
            journal_id = os.path.basename(x_dir)
            cluster_journal_entry = ClusterJournalEntry(journal_id=journal_id,
                                                        journal_dir=journal_dir)
            if not cluster_journal_entry.committed:
                continue
            try:
                cluster_journal_entry.lock(write=False)
            except ObjectDeleted:
                continue
            journal_entries.append(cluster_journal_entry)
            cluster_journal_entry.release()
        return journal_entries

    def get_cluster_out_journal(self):
        journal_dir = OBJECTS_JOURNAL_DIR
        journal_dirs = glob.glob(journal_dir + "/*")
        journal_dirs = [d for d in journal_dirs if not d.endswith(".deleting")]
        journal_entries = {}
        journal_entries_sorted = []
        for x_dir in journal_dirs:
            journal_id = os.path.basename(x_dir)
            cluster_journal_entry = ClusterJournalEntry(journal_id=journal_id,
                                                        journal_dir=journal_dir)
            if not cluster_journal_entry.committed:
                continue
            try:
                cluster_journal_entry.lock(write=False)
            except ObjectDeleted:
                continue
            try:
                try:
                    processed_timestamp = self.processed_journal_entries[cluster_journal_entry.journal_id]
                except KeyError:
                    pass
                else:
                    if cluster_journal_entry.timestamp == processed_timestamp:
                        continue
                try:
                    object_type = cluster_journal_entry.object_type
                except ObjectDeleted:
                    continue
                if not object_type:
                    continue
                try:
                    object_list = journal_entries[object_type]
                except KeyError:
                    object_list = []
                    journal_entries[object_type] = object_list
            finally:
                cluster_journal_entry.release()
            object_list.append(cluster_journal_entry)
        for object_type in config.object_add_order:
            try:
                object_list = journal_entries[object_type]
            except KeyError:
                object_list = []
            # Written on the entry so that whoever hands the entries out
            # can see where one object type ends. An object type may only
            # start once the one before it is through -- a token must not
            # reach a peer before its user.
            for cluster_journal_entry in object_list:
                cluster_journal_entry.sort_object_type = object_type
            journal_entries_sorted += object_list
        journal_entries_sorted += self.get_cluster_out_journal_trash()
        return journal_entries_sorted

    def get_cluster_in_journal(self):
        journal_files = sorted(glob.glob(CLUSTER_IN_JOURNAL_DIR + "/[0-9]*"))
        return journal_files

    def clean_cluster_out_journal(self):
        journal_entries = self.get_cluster_out_journal()
        journal_entries += self.get_cluster_out_journal_sessions()
        for cluster_journal_entry in journal_entries:
            events = cluster_journal_entry.get_object_events()
            for object_event in events:
                object_event.set()
                object_event.unlink()
            try:
                cluster_journal_entry.delete()
            except ObjectDeleted:
                pass

    def clean_cluster_in_journal(self):
        for journal_file in self.get_cluster_in_journal():
            os.remove(journal_file)

    def node_leave(self, node_name):
        self.node_disconnect(node_name)
        try:
            multiprocessing.online_nodes.pop(node_name)
        except KeyError:
            pass
        # It says them again when it comes back, with the code it then
        # runs.
        try:
            multiprocessing.node_config_versions.pop(node_name)
        except KeyError:
            pass
        try:
            multiprocessing.node_otpme_versions.pop(node_name)
        except KeyError:
            pass
        try:
            multiprocessing.member_nodes.pop(node_name)
        except KeyError:
            pass
        else:
            # Gone, so the LDAP load balancer must stop sending to it.
            # Its own health check would notice as well, this only
            # keeps it from trying in the first place.
            self.reload_haproxy()
        if self.node_conn:
            if self.node_conn.connected:
                self.node_conn.close()
            self.node_conn = None
        self.calc_quorum()
        # Wakeup cluster out event handler to re-process cluster journal entries.
        if not multiprocessing.cluster_out_event:
            return
        multiprocessing.cluster_out_event.set()

    def node_disconnect(self, node_name):
        try:
            multiprocessing.ready_nodes.pop(node_name)
        except KeyError:
            pass
        try:
            multiprocessing.peer_nodes_set_online.pop(node_name)
        except KeyError:
            pass
        # Say goodbye to the peer. Dropping the connection without it
        # makes the peer log a lost connection. close() sends the quit
        # command only while the connection is still up, so an already
        # closed one (e.g. after a timeout) just gets its socket freed.
        if self.node_conn:
            try:
                self.node_conn.close()
            except Exception as e:
                log_msg = _("Failed to close node connection: {node}: {error}", log=True)[1]
                log_msg = log_msg.format(node=node_name, error=e)
                self.logger.warning(log_msg)
        self.node_conn = None
        # Wakeup cluster out event handler to re-process cluster journal entries.
        if not multiprocessing.cluster_out_event:
            return
        multiprocessing.cluster_out_event.set()

    def get_conn_event_name(self, node_name, event_type="object"):
        conn_even_name = f"/cjournal-{event_type}-event-{node_name}"
        return conn_even_name

    def start_initial_sync(self, node_name):
        """ Start initial sync of sessions etc.. """
        while True:
            if config.daemon_shutdown:
                os._exit(0)
            if self.node_disabled:
                self.exit_child()
            try:
                clusterd_conn = self.get_clusterd_connection(node_name)
            except Exception as e:
                log_msg = _("Failed to get initial sync connection: {node}: {error}", log=True)[1]
                log_msg = log_msg.format(node=node_name, error=e)
                self.logger.warning(log_msg)
                time.sleep(1)
                continue
            sync_finished = False
            # Sync data objects.
            log_msg = _("Starting data sync with node: {node}", log=True)[1]
            log_msg = log_msg.format(node=node_name)
            self.logger.info(log_msg)
            skip_deletions = True
            if os.path.exists(config.node_joined_file):
                skip_deletions = False
            try:
                clusterd_conn.sync(skip_deletions=skip_deletions)
            except Exception as e:
                log_msg = _("Failed to sync with node: {node}: {error}", log=True)[1]
                log_msg = log_msg.format(node=node_name, error=e)
                self.logger.warning(log_msg)
                time.sleep(1)
                #config.raise_exception()
            else:
                log_msg = _("Data sync finished with node: {node}", log=True)[1]
                log_msg = log_msg.format(node=node_name)
                self.logger.info(log_msg)
                sync_finished = True
            try:
                clusterd_conn.sync_last_used()
            except Exception as e:
                log_msg = _("Failed to sync last used times with node: {node}: {error}", log=True)[1]
                log_msg = log_msg.format(node=node_name, error=e)
                self.logger.warning(log_msg)
                time.sleep(1)
                #config.raise_exception()
            else:
                log_msg = _("Data sync finished with node: {node}", log=True)[1]
                log_msg = log_msg.format(node=node_name)
                self.logger.info(log_msg)
                sync_finished = True
            # Sync trash objects.
            log_msg = _("Starting trash sync with node: {node}", log=True)[1]
            log_msg = log_msg.format(node=node_name)
            self.logger.info(log_msg)
            try:
                clusterd_conn.sync_trash()
            except Exception as e:
                log_msg = _("Failed to sync trash with node: {node}: {error}", log=True)[1]
                log_msg = log_msg.format(node=node_name, error=e)
                self.logger.warning(log_msg)
                time.sleep(1)
                #config.raise_exception()
            else:
                log_msg = _("Trash sync finished with node: {node}", log=True)[1]
                log_msg = log_msg.format(node=node_name)
                self.logger.info(log_msg)
                sync_finished = True
            # Short-lived states (WebAuthn, tiqr). The states sync hands
            # a state only to the nodes online at the time, so a node
            # that comes up now has none of the flows still running --
            # and a browser that started one elsewhere may finish it
            # here. Not a reason to hold the node back if it fails:
            # the states run out within minutes anyway.
            log_msg = _("Starting states sync with node: {node}", log=True)[1]
            log_msg = log_msg.format(node=node_name)
            self.logger.info(log_msg)
            try:
                clusterd_conn.sync_states()
            except Exception as e:
                log_msg = _("Failed to sync states with node: {node}: {error}", log=True)[1]
                log_msg = log_msg.format(node=node_name, error=e)
                self.logger.warning(log_msg)
            else:
                log_msg = _("States sync finished with node: {node}", log=True)[1]
                log_msg = log_msg.format(node=node_name)
                self.logger.info(log_msg)
            if sync_finished:
                break

    def start_interprocess_comm(self):
        """ Start cluster interprocess communication. """
        # Do not use connections/locks of parent process.
        multiprocessing.atfork(quiet=True)
        # Set proctitle.
        new_proctitle = f"{self.full_name} (Cluster IPC)"
        setproctitle.setproctitle(new_proctitle)
        def signal_handler(_signal, frame):
            if _signal != 15:
                if _signal != 2:
                    return
            # Cleanup IPC stuff.
            multiprocessing.cleanup()
            # Finally exit.
            os._exit(0)
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)
        while True:
            if config.daemon_shutdown:
                os._exit(0)
            if self.node_disabled:
                self.exit_child()
            try:
                multiprocessing.cluster_out_event.wait(timeout=3)
            except TimeoutReached:
                pass
            finally:
                multiprocessing.cluster_out_event.close()
            if config.two_node_setup:
                multiprocessing.two_node_setup_event.set()
                multiprocessing.two_node_setup_event.close()
            for node_name in multiprocessing.node_connections:
                conn_even_name = self.get_conn_event_name(node_name, event_type="object")
                conn_event = multiprocessing.Event(conn_even_name)
                conn_event.set()
                conn_event.close()
                # Also notify the sessions sync coordinator.
                sessions_event_name = self.get_conn_event_name(node_name, event_type="session")
                sessions_event = multiprocessing.Event(sessions_event_name)
                sessions_event.set()
                sessions_event.close()
                # Also notify the last used sync coordinator.
                last_used_event_name = self.get_conn_event_name(node_name, event_type="last_used")
                last_used_event = multiprocessing.Event(last_used_event_name)
                last_used_event.set()
                last_used_event.close()

    def get_master_node(self, quiet=False):
        """ Get master node.

        A vote of zero says "I cannot be master node" and no longer wins
        anything, not even from this node itself, and a vote that never
        arrived does not move the role: the two are told apart below,
        because a node that says it cannot hold the role has answered and
        one that says nothing has not.
        """
        node_fails = {}
        node_votes = {}
        # The nodes that answered, and answered zero. A node that did not
        # answer at all is in neither this nor node_votes.
        node_said_no = set()

        while True:
            if config.daemon_shutdown:
                os._exit(0)
            if self.node_disabled:
                self.exit_child()
            enabled_nodes = list(self.get_enabled_nodes())
            try:
                master_node = multiprocessing.master_node['master']
            except KeyError:
                master_node = None
            if master_node:
                enabled_nodes.remove(master_node)
                enabled_nodes.append(master_node)
            for node_name in enabled_nodes:
                if node_name == self.host_name:
                    node_vote = calc_node_vote()
                    node_votes[self.host_name] = node_vote
                    if node_vote.get('vote', 0) == 0:
                        node_said_no.add(self.host_name)
                    else:
                        node_said_no.discard(self.host_name)
                    if config.debug_level("cluster") > 0:
                        if not quiet:
                            log_msg = _("Got cluster vote from node: {node}: {vote}", log=True)[1]
                            log_msg = log_msg.format(node=node_name, vote=node_vote)
                            self.logger.debug(log_msg)
                    continue
                try:
                    clusterd_conn = self.get_clusterd_connection(node_name)
                except Exception as e:
                    self.node_disconnect(node_name)
                    try:
                        node_fails[node_name] += 1
                    except Exception:
                        node_fails[node_name] = 1
                    # A node that is down is nothing to worry about. The
                    # node that holds the master role is: without its vote
                    # whoever is left is the candidate, so this is the step
                    # where the role moves, and it had no trace at all.
                    if node_name == master_node:
                        log_msg = _("Master node election: cannot reach the node that is master node, so it cannot keep the role: {node}: {error}", log=True)[1]
                        log_msg = log_msg.format(node=node_name, error=e)
                        self.log_lasting(f"vote-no-conn-{node_name}", log_msg)
                    elif not quiet:
                        log_msg = _("Master node election: cannot reach node, it does not count: {node}: {error}", log=True)[1]
                        log_msg = log_msg.format(node=node_name, error=e)
                        self.logger.debug(log_msg)
                    try:
                        node_votes.pop(node_name)
                    except KeyError:
                        pass
                    time.sleep(1)
                    continue
                try:
                    x_node_vote = clusterd_conn.get_node_vote()
                except Exception as e:
                    self.node_disconnect(node_name)
                    log_msg = _("Failed to get cluster vote: {node}: {error}", log=True)[1]
                    log_msg = log_msg.format(node=node_name, error=e)
                    self.logger.warning(log_msg)
                    x_node_vote = None
                if not x_node_vote or x_node_vote.get('vote', 0) == 0:
                    # A vote of zero says "I cannot be master node". A node
                    # that has not finished its first sync with the master
                    # says it, and so does one that takes no part in the
                    # voting at all, and both are ordinary -- a node that
                    # was just enabled says it for as long as it syncs.
                    #
                    # From the node that holds the role it is not ordinary:
                    # it gives the role up, and whoever is left takes it.
                    if node_name == master_node:
                        log_msg = _("Master node election: the node that is master node says it cannot be, so it gives the role up: {node}", log=True)[1]
                        log_msg = log_msg.format(node=node_name)
                        self.log_lasting(f"vote-zero-{node_name}", log_msg)
                    elif not quiet:
                        log_msg = _("Master node election: node says it cannot be master node, it does not count: {node}", log=True)[1]
                        log_msg = log_msg.format(node=node_name)
                        self.logger.debug(log_msg)
                    # It answered, and the answer was no. Only an answer
                    # that never came leaves the role where it is.
                    if x_node_vote:
                        node_said_no.add(node_name)
                    try:
                        node_votes.pop(node_name)
                    except KeyError:
                        pass
                    continue
                if config.debug_level("cluster") > 0:
                    if not quiet:
                        log_msg = _("Got cluster vote from node: {node}: {vote}", log=True)[1]
                        log_msg = log_msg.format(node=node_name, vote=x_node_vote)
                        self.logger.debug(log_msg)
                node_said_no.discard(node_name)
                node_votes[node_name] = x_node_vote

            conn_tries_done = True
            for x_node in multiprocessing.online_nodes:
                if x_node in node_votes:
                    continue
                try:
                    x_node_fails = node_fails[x_node]
                except Exception:
                    x_node_fails = 0
                if x_node_fails < 3:
                    continue
                conn_tries_done = False

            if not conn_tries_done:
                continue
            break

        node_revisions = []
        _node_votes = node_votes.copy()
        for x in _node_votes:
            node_revision = _node_votes[x]['revision']
            node_revisions.append(node_revision)

        try:
            master_node = multiprocessing.master_node['master']
        except KeyError:
            master_node = None
        if not master_node:
            if len(set(node_revisions)) > 1:
                highest_revision = sorted(node_revisions)[-1]
                for x in dict(_node_votes):
                    node_revision = _node_votes[x]['revision']
                    if node_revision == highest_revision:
                        continue
                    _node_votes.pop(x)

        if self.node_disabled:
            self.exit_child()

        # A vote of zero says "I cannot be master node". A peer that says it
        # is dropped where the answer comes in, but our own vote went into
        # the tally unlooked at, so this node could be elected on a zero
        # while another node had a real vote -- the one thing a zero is
        # there to prevent.
        #
        # Put aside and not thrown away, because where a zero is all there
        # is it still has to win: that is how a cluster starts at all. On a
        # node that has just come up the sync list is empty and the sync
        # file is gone, so every node says zero, and one of them has to
        # become master before any of them can say it has synced.
        #
        # A vote below zero is another matter and competes as it is: that is
        # a node that has been up longest and has no sync file yet, which is
        # how the first master of a fresh realm is found.
        zero_votes = {}
        for x_node in dict(_node_votes):
            if _node_votes[x_node].get('vote', 0) != 0:
                continue
            zero_votes[x_node] = _node_votes.pop(x_node)

        # An answer that never came must not move the role. As far as the
        # cluster is concerned the node that holds it is still up, so this
        # is a moment of silence and not a node that went away -- and one
        # connection that did not get through was enough for whoever asked
        # to elect itself and keep the role from then on, because winning
        # stamps the winner's own sync file.
        #
        # A node that really goes away is taken out of online_nodes by the
        # node check, and then the election runs as it always did and the
        # cluster finds a new master. And a master that answered that it
        # cannot hold the role has spoken, so that is not this case either.
        if master_node and master_node not in _node_votes:
            if master_node not in node_said_no:
                if master_node in multiprocessing.online_nodes:
                    log_msg = _("Master node election: no vote from the node that is master node, leaving the role with it: {node}", log=True)[1]
                    log_msg = log_msg.format(node=master_node)
                    self.log_lasting(f"vote-missing-master-{master_node}", log_msg)
                    return master_node, node_votes

        x_sort = lambda x: _node_votes[x]['vote']
        node_scores_sorted = sorted(_node_votes, key=x_sort, reverse=True)
        if len(node_scores_sorted) == 0:
            if master_node:
                # Nobody stands for it, so whoever holds it keeps it. There
                # is nothing to be gained by taking it off the only node
                # that has it.
                log_msg = _("Master node election: no node stands for it, leaving the role with: {node}", log=True)[1]
                log_msg = log_msg.format(node=master_node)
                self.log_lasting(f"vote-nobody-{master_node}", log_msg)
                return master_node, node_votes
            if zero_votes:
                # Nothing but zeros and no master node: this is a cluster
                # coming up, and one of them has to take the role before
                # any of them can be in sync.
                _node_votes = zero_votes
                x_sort = lambda x: _node_votes[x]['vote']
                node_scores_sorted = sorted(_node_votes, key=x_sort,
                                            reverse=True)
            else:
                msg = _("Cannot get master node: No node votes.")
                raise MasterNodeElectionFailed(msg)
        new_master_node = node_scores_sorted[0]

        return new_master_node, node_votes

    def do_master_node_election(self):
        """ Do master node election. """
        # Get new master node.
        new_master_node, node_scores = self.get_master_node()

        try:
            old_master_node = multiprocessing.master_node['master']
        except KeyError:
            old_master_node = None
        if old_master_node != new_master_node:
            node_name = config.host_data['name']
            if new_master_node == node_name:
                sync_time = time.time()
                config.touch_node_sync_file(sync_time)
            log_msg = _("Node votes: {scores}", log=True)[1]
            log_msg = log_msg.format(scores=node_scores)
            self.logger.info(log_msg)
            print(f"New master node: {new_master_node}")

            import pprint
            pprint.pprint(node_scores)

        required_votes = self.calc_quorum()[1]
        if len(node_scores) >= required_votes:
            return new_master_node
        msg = _("Master node election failed: Not enough votes")
        for x in node_scores:
            msg = f"{msg}: {x}"
        raise MasterNodeElectionFailed(msg)

    def get_enabled_nodes(self):
        search_attributes = {
                            'uuid'      : {'value':"*"},
                            'enabled'   : {'value':True},
                            }
        enabled_nodes = {}
        result = backend.search(object_type="node",
                            attributes=search_attributes,
                            realm=config.realm,
                            site=config.site,
                            return_type="instance")
        for node in result:
            if not node.enabled:
                continue
            enabled_nodes[node.name] = node
        return enabled_nodes

    def calc_quorum(self):
        """ Calculate cluster quorum. """
        # Get enabled nodes.
        enabled_nodes = self.get_enabled_nodes()
        # Check for configured required quorum.
        own_site = backend.get_object(uuid=config.site_uuid)
        if own_site.required_votes:
            required_votes = own_site.required_votes
        else:
            # We need at least half of the enabled nodes to gain quorum.
            required_votes = len(enabled_nodes) / 2

        quorum = False
        try:
            master_node_candidate = self.get_master_node(quiet=True)[0]
        except MasterNodeElectionFailed as e:
            log_msg = str(e)
            self.logger.critical(log_msg)
            current_votes = 1
            return current_votes, required_votes, quorum

        # Get current (active) node votes including own node.
        current_votes = 0
        node_vote_data = calc_node_vote()
        node_vote = node_vote_data['vote']
        if node_vote != 0:
            current_votes = 1
        for node_name in multiprocessing.online_nodes:
            try:
                clusterd_conn = self.get_clusterd_connection(node_name)
            except Exception:
                self.node_disconnect(node_name)
                continue

            if node_name != master_node_candidate:
                try:
                    if not clusterd_conn.get_master_sync_status():
                        continue
                except Exception as e:
                    self.node_disconnect(node_name)
                    log_msg = _("Failed to get master sync status: {node}: {error}", log=True)[1]
                    log_msg = log_msg.format(node=node_name, error=e)
                    self.logger.warning(log_msg)
                    continue

            try:
                x_node_vote = clusterd_conn.get_node_vote()
            except Exception as e:
                self.node_disconnect(node_name)
                log_msg = _("Failed to get cluster node vote: {node}: {error}", log=True)[1]
                log_msg = log_msg.format(node=node_name, error=e)
                self.logger.warning(log_msg)
                continue
            if not x_node_vote or x_node_vote.get('vote', 0) == 0:
                continue

            current_votes += 1

        if current_votes >= required_votes:
            quorum = True

        # Set global quorum.
        config.cluster_quorum = quorum
        multiprocessing.cluster_quorum['quorum'] = current_votes
        # Check if we have enough member nodes.
        member_nodes_count = len(multiprocessing.member_nodes) + 1
        if member_nodes_count < required_votes:
            config.cluster_status = False
            # Stop ldapd.
            self.stop_ldapd()
        else:
            if os.path.exists(config.node_sync_file):
                if not config.cluster_status:
                    config.cluster_status = True
                    # Start ldapd.
                    self.start_ldapd()

        return current_votes, required_votes, quorum

    def set_node_setup(self):
        """ Set node setup parameters. """
        # If admin set required votes to 1 and we have no member
        # nodes we have to enable two node setup.
        own_site = backend.get_object(uuid=config.site_uuid)
        if own_site.required_votes == 1:
            if len(multiprocessing.member_nodes) == 0:
                config.two_node_setup = True
                return

        search_attrs = {
                        'uuid'      : {'value':"*"},
                        'enabled'   : {'value':True},
                    }
        enabled_nodes = backend.search(object_type="node",
                                    attributes=search_attrs,
                                    realm=config.realm,
                                    site=config.site,
                                    return_type="name")

        if self.node_disabled:
            return

        if len(enabled_nodes) == 1:
            if not config.one_node_setup:
                log_msg = _("Switched to one-node-setup.", log=True)[1]
                self.logger.info(log_msg)
            config.one_node_setup = True
            config.two_node_setup = False
        elif len(enabled_nodes) == 2:
            if not config.two_node_setup:
                log_msg = _("Switched to two-node-setup.", log=True)[1]
                self.logger.info(log_msg)
            config.one_node_setup = False
            config.two_node_setup = True
        else:
            if config.one_node_setup or config.two_node_setup:
                log_msg = _("Switched to multi-node-setup.", log=True)[1]
                self.logger.info(log_msg)
            config.one_node_setup = False
            config.two_node_setup = False

    def handle_node_connections(self):
        """ Handle node connections. """
        # Set node setup.
        self.set_node_setup()

        if config.two_node_setup:
            if not self.two_node_handler_child:
                self.two_node_handler_child = multiprocessing.start_process(name=self.name,
                                                target=self.start_two_node_handler,
                                                hard_exit=True)
        else:
            if self.two_node_handler_child:
                self.two_node_handler_child.terminate()
                self.two_node_handler_child.join()
                self.two_node_handler_child = None

        # Make sure left over events are handled.
        if config.one_node_setup:
            self.clean_cluster_out_journal()
            self.check_nsscache_sync()

        # Get all nodes.
        result = backend.search(object_type="node",
                            attribute="uuid",
                            value="*",
                            realm=config.realm,
                            site=config.site,
                            return_type="instance")
        all_nodes = {}
        enabled_nodes = {}
        for node in result:
            if node.uuid == config.uuid:
                continue
            all_nodes[node.name] = node
            if not node.enabled:
                continue
            enabled_nodes[node.name] = node

        try:
            own_node = all_nodes[self.host_name]
        except KeyError:
            own_node = None
        if own_node and not own_node.enabled:
            log_msg = _("Node disabled. Closing cluster connections.", log=True)[1]
            self.logger.warning(log_msg)
            if self.node_check_connections:
                self.close_node_check_connections()
            if self.node_write_connections:
                self.close_node_write_connections()
            if self.node_sessions_connections:
                self.close_node_sessions_connections()
            if self.node_last_used_connections:
                self.close_node_last_used_connections()
            if self.node_states_sync_connections:
                self.close_node_states_sync_connections()
            return

        # Make sure we have a connection to all nodes.
        for node_name in enabled_nodes:
            try:
                node = enabled_nodes[node_name]
            except KeyError:
                continue
            if not node.enabled:
                continue
            if node.name == self.host_name:
                continue
            try:
                proc = self.node_check_connections[node_name]
            except Exception:
                continue
            if not proc.is_alive():
                self.close_node_check_connection(node_name)
                try:
                    multiprocessing.node_connections.pop(node_name)
                except KeyError:
                    pass
            try:
                proc = self.node_write_connections[node_name]
            except Exception:
                continue
            if not proc.is_alive():
                self.close_node_write_connection(node_name)
                try:
                    multiprocessing.node_connections.pop(node_name)
                except KeyError:
                    pass
            try:
                proc = self.node_sessions_connections[node_name]
            except Exception:
                continue
            if not proc.is_alive():
                self.close_node_sessions_connection(node_name)
                try:
                    multiprocessing.node_connections.pop(node_name)
                except KeyError:
                    pass
            try:
                proc = self.node_last_used_connections[node_name]
            except Exception:
                continue
            if not proc.is_alive():
                self.close_node_last_used_connection(node_name)
                try:
                    multiprocessing.node_connections.pop(node_name)
                except KeyError:
                    pass
            try:
                proc = self.node_states_sync_connections[node_name]
            except Exception:
                continue
            if not proc.is_alive():
                self.close_node_states_sync_connection(node_name)
                try:
                    multiprocessing.node_connections.pop(node_name)
                except KeyError:
                    pass

        for node_name in enabled_nodes:
            try:
                node = enabled_nodes[node_name]
            except KeyError:
                continue
            if not node.enabled:
                continue
            if node.name == self.host_name:
                continue
            if node.name not in self.node_check_connections:
                proc = multiprocessing.start_process(name=self.name,
                                            target=self.start_node_check_connection,
                                            target_args=(node.name,))
                self.node_check_connections[node.name] = proc
            if node.name not in self.node_write_connections:
                proc = multiprocessing.start_process(name=self.name,
                                            target=self.start_node_write_connection,
                                            hard_exit=True,
                                            target_args=(node.name,))
                self.node_write_connections[node.name] = proc
            if node.name not in self.node_sessions_connections:
                proc = multiprocessing.start_process(name=self.name,
                                            target=self.start_node_sessions_connection,
                                            hard_exit=True,
                                            target_args=(node.name,))
                self.node_sessions_connections[node.name] = proc
            if node.name not in self.node_last_used_connections:
                proc = multiprocessing.start_process(name=self.name,
                                            target=self.start_node_last_used_connection,
                                            hard_exit=True,
                                            target_args=(node.name,))
                self.node_last_used_connections[node.name] = proc
            if node.name not in self.node_states_sync_connections:
                proc = multiprocessing.start_process(name=self.name,
                                            target=self.start_node_states_sync_connection,
                                            hard_exit=True,
                                            target_args=(node.name,))
                self.node_states_sync_connections[node.name] = proc
            multiprocessing.node_connections[node.name] = True
        # Remove connection to e.g. disabled nodes.
        for node_name in dict(self.node_check_connections):
            try:
                node = enabled_nodes[node_name]
            except KeyError:
                node = None
            if node and node.enabled:
                continue
            self.close_node_check_connection(node_name)
            self.node_leave(node_name)
            try:
                multiprocessing.node_connections.pop(node_name)
            except KeyError:
                pass
        for node_name in dict(self.node_write_connections):
            try:
                node = all_nodes[node_name]
            except KeyError:
                node = None
            if node and node.enabled:
                continue
            self.close_node_write_connection(node_name)
            self.node_leave(node_name)
            try:
                multiprocessing.node_connections.pop(node_name)
            except KeyError:
                pass
        for node_name in dict(self.node_sessions_connections):
            try:
                node = all_nodes[node_name]
            except KeyError:
                node = None
            if node and node.enabled:
                continue
            self.close_node_sessions_connection(node_name)
            self.node_leave(node_name)
            try:
                multiprocessing.node_connections.pop(node_name)
            except KeyError:
                pass
        for node_name in dict(self.node_last_used_connections):
            try:
                node = all_nodes[node_name]
            except KeyError:
                node = None
            if node and node.enabled:
                continue
            self.close_node_last_used_connection(node_name)
            self.node_leave(node_name)
            try:
                multiprocessing.node_connections.pop(node_name)
            except KeyError:
                pass
        for node_name in dict(self.node_states_sync_connections):
            try:
                node = all_nodes[node_name]
            except KeyError:
                node = None
            if node and node.enabled:
                continue
            self.close_node_states_sync_connection(node_name)
            self.node_leave(node_name)
            try:
                multiprocessing.node_connections.pop(node_name)
            except KeyError:
                pass

    def switch_master_node(self, current_master_node, new_master_node):
        """ Switch master node. """
        if new_master_node == self.host_name \
        and current_master_node != self.host_name:
            # Before we are it: the locks the master before us gave out
            # are not in our table. See cluster_lock.py.
            cluster_lock.became_master()
        multiprocessing.master_node['master'] = new_master_node
        if new_master_node == self.host_name:
            # idled and racd must not keep the floating IP from coming
            # up: every other node and host reaches the master there.
            # Their start failed ("otpme-controld is not running."), the
            # switch ended before the IP, and no node came online
            # (2026-11-27).
            # Start idled.
            self.send_daemon_command_logged("idled", "start")
            # Start racd. Both sides of a remote access session are
            # told to meet at the floating IP, so the meeting point
            # goes where the role goes.
            self.send_daemon_command_logged("racd", "start")
            # Start restd. It runs commands like mgmtd, and mgmtd takes
            # them only on the master node.
            self.send_daemon_command_logged("restd", "start")
            log_msg = _("Sending request to configure floating IP.", log=True)[1]
            self.logger.info(log_msg)
            self.comm_handler.send("controld", command="configure_floating_ip")
        elif current_master_node == self.host_name:
            # Stop idled.
            self.send_daemon_command_logged("idled", "stop")
            # Stop racd.
            self.send_daemon_command_logged("racd", "stop")
            # Stop restd.
            self.send_daemon_command_logged("restd", "stop")
            log_msg = _("Sending request to deconfigure floating IP.", log=True)[1]
            self.logger.info(log_msg)
            self.comm_handler.send("controld", command="deconfigure_floating_ip")
        else:
            config.master_failover = False

        if current_master_node != new_master_node:
            log_msg = _("Master node elected: {node}", log=True)[1]
            log_msg = log_msg.format(node=new_master_node)
            self.logger.info(log_msg)

        if new_master_node == self.host_name:
            return

        if current_master_node is not None:
            return

        if new_master_node is None:
            return

        self.wait_for_master_node_failover(new_master_node)

    def wait_for_master_node_failover(self, master_node):
        """ Wait for master node to finish failover. """
        # Wait for master node to finish failover.
        max_tries = 3
        current_try = 0
        while True:
            if config.daemon_shutdown:
                os._exit(0)
            if self.node_disabled:
                self.exit_child()
            try:
                clusterd_conn = self.get_clusterd_connection(master_node)
            except Exception as e:
                self.node_disconnect(master_node)
                log_msg = _("Error getting cluster connection: {node}: {error}", log=True)[1]
                log_msg = log_msg.format(node=master_node, error=e)
                self.logger.warning(log_msg)
                current_try += 1
                if current_try >= max_tries:
                    log_msg = _("Failed to get cluster connection after {tries} tries.", log=True)[1]
                    log_msg = log_msg.format(tries=max_tries)
                    self.logger.warning(log_msg)
                    return
                time.sleep(1)
                continue
            try:
                master_failover_status = clusterd_conn.get_master_failover_status()
            except Exception as e:
                self.node_disconnect(master_node)
                log_msg = _("Failed to get master failover status: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                current_try += 1
                if current_try >= max_tries:
                    log_msg = _("Failed to get master failover status after {tries} tries.", log=True)[1]
                    log_msg = log_msg.format(tries=max_tries)
                    self.logger.warning(log_msg)
                    return
                time.sleep(1)
                continue
            current_try = 0
            if not master_failover_status:
                break
            time.sleep(1)

    def get_clusterd_connection(self, node_name, timeout=60, quiet=True):
        socket_uri = stuff.get_daemon_socket("clusterd", node_name)
        try:
            clusterd_conn = connections.get("clusterd",
                                            timeout=timeout,
                                            socket_uri=socket_uri,
                                            quiet_autoconnect=quiet,
                                            compress_request=False)
        except HostDisabled as e:
            log_msg = _("Failed to get cluster connection: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)
            # Check if node is disabled on master node.
            try:
                master_node_conn = connections.get("clusterd",
                                                timeout=3,
                                                quiet_autoconnect=True,
                                                compress_request=False)
            except HostDisabled as e:
                self.disable_node()
            else:
                master_node_conn.close()
            raise
        return clusterd_conn

    def get_node_connection(self, node_name, quiet=False):
        if self.node_conn:
            try:
                self.node_conn.ping()
            except (ConnectionTimeout, ConnectionError, ConnectionQuit):
                self.node_disconnect(node_name)
            except Exception as e:
                self.node_disconnect(node_name)
                log_msg = _("Failed to send ping command: {node}: {error}", log=True)[1]
                log_msg = log_msg.format(node=node_name, error=e)
            else:
                return self.node_conn

        if self.node_conn is None:
            try:
                self.node_conn = self.get_clusterd_connection(node_name)
            except NoClusterService:
                if not self.node_offline:
                    self.node_leave(node_name)
                    self.node_offline = True
            except Exception as e:
                if not self.node_offline:
                    if not quiet:
                        log_msg = _("Failed to get cluster connection: {node}: {error}", log=True)[1]
                        log_msg = log_msg.format(node=node_name, error=e)
                        self.logger.warning(log_msg)
                    self.node_leave(node_name)
                    self.node_offline = True
                return None
            else:
                multiprocessing.online_nodes[node_name] = True
                if self.node_offline:
                    if not quiet:
                        log_msg = _("Node is online: {node}", log=True)[1]
                        log_msg = log_msg.format(node=node_name)
                        self.logger.info(log_msg)
                    self.node_offline = False
                return self.node_conn

    def do_node_check(self, node_name):
        node_conn = self.get_node_connection(node_name)
        if not node_conn:
            self.node_leave(node_name)
            return False

        if self.host_name not in multiprocessing.master_sync_done:
            return False

        try:
            current_master_node = multiprocessing.master_node['master']
        except KeyError:
            return False

        if current_master_node != node_name:
            try:
                if not self.node_conn.get_master_sync_status():
                    log_msg = _("Waiting for node to finish master sync: {node}", log=True)[1]
                    log_msg = log_msg.format(node=node_name)
                    self.logger.info(log_msg)
                    return False
            except Exception as e:
                self.node_disconnect(node_name)
                log_msg = _("Failed to get master sync status: {node}: {error}", log=True)[1]
                log_msg = log_msg.format(node=node_name, error=e)
                self.logger.critical(log_msg)
                return False

        # Node should join the cluster.
        self.member_candidate = True

        return True

    def do_master_node_sites_sync(self, master_node):
        """ Get the realm and the sites from the master node, before the
        objects of the sites are synced.

        Our copy of the site may be old, e.g. in maintenance, and a site
        that was added while we were down is not known here. Only realm
        and sites: the rest comes with the objects.

        A failure does not hold us up. hostd syncs them when the cluster
        is ready. """
        from otpme.lib.classes.command_handler import CommandHandler
        log_msg = _("Starting initial sync of realm/sites with master node: {node}", log=True)[1]
        log_msg = log_msg.format(node=master_node)
        self.logger.info(log_msg)
        try:
            socket_uri = stuff.get_daemon_socket("syncd", master_node)
            sync_status = CommandHandler().do_sync(sync_type="sites",
                                                realm=config.realm,
                                                site=config.site,
                                                socket_uri=socket_uri,
                                                check_connected_site=False,
                                                sites_object_types=("realm", "site"),
                                                # There is none yet, but
                                                # we know the master node.
                                                need_cluster_status=False)
        except Exception as e:
            config.raise_exception()
            log_msg = _("Initial sync of realm/sites failed: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)
            return
        if sync_status is False:
            log_msg = _("Initial sync of realm/sites failed: {error}", log=True)[1]
            log_msg = log_msg.format(error=master_node)
            self.logger.warning(log_msg)

    def do_master_node_sync(self, master_node, realm, site, sync_last_used=False):
        """ Start initial sync with master node. """
        from otpme.lib.classes.command_handler import CommandHandler
        try:
            socket_uri = stuff.get_daemon_socket("syncd", master_node)
        except Exception as e:
            log_msg = _("Failed to get syncd socket: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)
            return

        log_msg = _("Starting initial sync with master node: {node}", log=True)[1]
        log_msg = log_msg.format(node=master_node)
        self.logger.info(log_msg)
        max_tries = 3
        current_try = 0
        no_master_node_until = None
        command_handler = CommandHandler()
        while True:
            if config.daemon_shutdown:
                os._exit(0)
            if self.node_disabled:
                self.exit_child()
            skip_deletions = True
            run_nsscache_sync = False
            if os.path.exists(config.node_joined_file):
                skip_deletions = False
                run_nsscache_sync = True
            # Run initial sync.
            try:
                sync_status = command_handler.do_sync(sync_type="objects",
                                                    realm=realm,
                                                    site=site,
                                                    max_tries=10,
                                                    sync_last_used=sync_last_used,
                                                    ignore_changed_objects=True,
                                                    skip_object_deletion=skip_deletions,
                                                    socket_uri=socket_uri,
                                                    check_connected_site=False)
            except NoMasterNode as e:
                # We elected it from the votes we got, and its own
                # election has not made a master node yet. Not a failure:
                # waited for, up to NO_MASTER_NODE_WAIT, and only then a
                # failed try.
                now = time.time()
                if no_master_node_until is None:
                    no_master_node_until = now + NO_MASTER_NODE_WAIT
                if now < no_master_node_until:
                    log_msg = _("Initial sync: {node} knows no master node yet, waiting for the election: {error}", log=True)[1]
                    log_msg = log_msg.format(node=master_node, error=e)
                    self.logger.info(log_msg)
                    time.sleep(1)
                    continue
                sync_status = False
                log_msg = _("Initial sync of objects failed: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
            except Exception as e:
                config.raise_exception()
                sync_status = False
                log_msg = _("Initial sync of objects failed: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
            if sync_status is False:
                current_try += 1
                if current_try >= max_tries:
                    log_msg = _("Initial sync failed after {tries} tries.", log=True)[1]
                    log_msg = log_msg.format(tries=max_tries)
                    self.logger.warning(log_msg)
                    return sync_status
                time.sleep(1)
                continue
            # Run nsscache sync.
            if run_nsscache_sync:
                try:
                    sync_status = command_handler.do_sync(sync_type="nsscache",
                                                        realm=realm,
                                                        site=site,
                                                        check_connected_site=False)
                except Exception as e:
                    sync_status = False
                    log_msg = _("Initial sync of nsscache failed: {error}", log=True)[1]
                    log_msg = log_msg.format(error=e)
                    self.logger.warning(log_msg)
                if sync_status is False:
                    log_msg = _("Initial nsscache sync failed.", log=True)[1]
                    self.logger.warning(log_msg)
                    return sync_status
            #filetools.delete(config.node_joined_file)
            log_msg = _("Initial sync with master node finished.", log=True)[1]
            self.logger.info(log_msg)
            break
        return sync_status

    def start_cluster_communication(self, **kwargs):
        """ Start cluster communication. """
        # Do not use connections/locks of parent process.
        multiprocessing.atfork(quiet=True)
        self.node_conn = None
        try:
            self._start_cluster_communication(**kwargs)
        except Exception as e:
            log_msg = _("Error in cluster communication method: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
            config.raise_exception()

    def _start_cluster_communication(self, reload=False):
        """ Start cluster communication. """
        from otpme.lib.classes.command_handler import CommandHandler
        # Set proctitle.
        new_proctitle = f"{self.full_name} (Cluster communication)"
        setproctitle.setproctitle(new_proctitle)
        def signal_handler(_signal, frame):
            if _signal != 15:
                if _signal != 2:
                    return
            # Close all cluster connections.
            self.close_node_check_connections()
            self.close_node_write_connections()
            self.close_node_sessions_connections()
            self.close_node_last_used_connections()
            self.close_node_states_sync_connections()
            # Cleanup IPC stuff.
            multiprocessing.cleanup()
            # Finally exit.
            os._exit(0)
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)

        # Update logger with new PID and daemon name.
        self.pid = os.getpid()
        log_banner = f"{self.full_name}:"
        self.logger = log.setup_logger(banner=log_banner, pid=self.pid)

        if not reload:
            multiprocessing.master_node.clear()
            multiprocessing.radius_reload_queue.clear()
            multiprocessing.nsscache_sync_queue.clear()
            multiprocessing.daemon_reload_queue.clear()
            multiprocessing.master_sync_done.clear()

        config.cluster_status = False
        config.cluster_vote_participation = True

        wait_for_second_node = False
        if config.two_node_setup:
            wait_for_second_node = True
        quorum_check_interval = 3
        quorum_message_sent = False
        # When we started to wait for the second node. Measured in
        # seconds, not in rounds: a round takes quorum_check_interval.
        second_node_wait_start = None
        while True:
            if config.daemon_shutdown:
                os._exit(0)
            if self.node_disabled:
                self.exit_child()
            # There is no periodic rewriting of our own vote here, and there
            # must not be one. The vote of a node is the mtime of its sync
            # time file, and an election compares those mtimes, read one
            # after the other. As long as no vote moves while they are being
            # read, every node adds up the same numbers and comes to the
            # same winner. A vote that is rewritten on a tick breaks that:
            # the numbers a node reads no longer say who should hold the
            # role, only who wrote last, and two nodes that both think they
            # hold it keep overtaking each other for good -- each one asks
            # itself last (see get_master_node()), so each one keeps winning
            # its own election while the other does the same. That is a
            # split brain that cannot heal, with both nodes taking the
            # floating IP.
            #
            # Such a tick was here once, against a stale stamp overtaking
            # the master. That stamp came from handle_cluster_out_journal(),
            # which stamped this node whenever any peer joined the cluster,
            # on a slave as well -- so a slave that a peer joined had the
            # newest vote in the cluster and elected itself. That stamp is
            # gone, and with it the reason for this one: the role's own
            # stamp is written when it wins an election and at the end of a
            # journal round, a slave gets sync_time-300 from the master and
            # so cannot overtake it, and the deliberate ways to hand the
            # role over (preferred master node, manual failover) write their
            # own stamp on purpose.
            # Handle node connections.
            self.handle_node_connections()
            # Handle nsscache sync.
            if self.nsscache_sync.value and not nsscache.status():
                # Skip nsscache sync if last object creation was within the last 30 seconds.
                min_seconds = 10
                now = time.time()
                data_revision = config.get_data_revision()
                start_nsscache_sync = False
                age = now - data_revision
                if age > min_seconds:
                    start_nsscache_sync = True
                age = now - self.last_nsscache_sync
                if age < 30:
                    start_nsscache_sync = False
                if start_nsscache_sync:
                    try:
                        command_handler = CommandHandler()
                        command_handler.start_sync(sync_type="nsscache")
                    except Exception as e:
                        log_msg = _("Failed to trigger nsscache sync: {error}", log=True)[1]
                        log_msg = log_msg.format(error=e)
                        self.logger.warning(log_msg)
                    else:
                        log_msg = _("Triggered nsscache sync.", log=True)[1]
                        self.logger.info(log_msg)
                        self.last_nsscache_sync = now
                        self.nsscache_sync.value = False

            if self.host_name not in multiprocessing.master_sync_done:
                try:
                    master_node = self.get_master_node(quiet=True)[0]
                except MasterNodeElectionFailed as e:
                    log_msg = str(e)
                    self.logger.critical(log_msg)
                    time.sleep(quorum_check_interval)
                    continue
                if master_node == self.host_name:
                    multiprocessing.master_sync_done.append(self.host_name)
                else:
                    try:
                        clusterd_conn = self.get_clusterd_connection(master_node)
                    except Exception as e:
                        log_msg = _("Failed to get master node connection: {node}: {error}", log=True)[1]
                        log_msg = log_msg.format(node=master_node, error=e)
                        self.logger.warning(log_msg)
                        time.sleep(1)
                        continue
                    try:
                        clusterd_conn.set_node_online()
                    except Exception as e:
                        log_msg = _("Failed to set node online on master node: {node}: {error}", log=True)[1]
                        log_msg = log_msg.format(node=master_node, error=e)
                        self.logger.warning(log_msg)
                        time.sleep(1)
                        continue
                    try:
                        remote_data_revision = clusterd_conn.get_data_revision()
                    except Exception as e:
                        log_msg = _("Failed to get data revision: {node}: {error}", log=True)[1]
                        log_msg = log_msg.format(node=master_node, error=e)
                        self.logger.warning(log_msg)
                        time.sleep(1)
                        continue
                    local_data_revision = config.get_data_revision()
                    if remote_data_revision >= local_data_revision:
                        while True:
                            cluster_journal_files = self.get_cluster_in_journal()
                            if cluster_journal_files:
                                multiprocessing.cluster_in_event.set()
                                time.sleep(0.1)
                                continue
                            break
                        # Before we ask which sites there are.
                        self.do_master_node_sites_sync(master_node)
                        sites = backend.search(object_type="site",
                                                attribute="uuid",
                                                value="*",
                                                realm=config.realm,
                                                return_type="name")
                        sync_failed = False
                        for site in sites:
                            sync_status = self.do_master_node_sync(master_node=master_node,
                                                                    realm=config.realm,
                                                                    site=site,
                                                                    sync_last_used=True)
                            if sync_status is not None:
                                sync_status = self.do_master_node_sync(master_node=master_node,
                                                                        realm=config.realm,
                                                                        site=site,
                                                                        sync_last_used=True)
                            if sync_status is False:
                                sync_failed = True
                        if sync_failed:
                            continue
                        if self.host_name not in multiprocessing.master_sync_done:
                            multiprocessing.master_sync_done.append(self.host_name)
                    else:
                        multiprocessing.master_sync_done.append(self.host_name)
                    # Start initial data sync.
                    self.start_initial_sync(master_node)
                    # Remove new joined node file.
                    filetools.delete(config.node_joined_file)

            # Get quorum.
            current_votes, required_votes, quorum = self.calc_quorum()

            quorum_msg = _("Gained quorum {current} ({required} required)")
            quorum_msg = quorum_msg.format(current=current_votes, required=required_votes)
            no_quorum_msg = _("Waiting for quorum {current} ({required} required)")
            no_quorum_msg = no_quorum_msg.format(current=current_votes, required=required_votes)
            if quorum:
                if not quorum_message_sent:
                    log_msg = quorum_msg
                    quorum_message_sent = True
                    self.logger.info(log_msg)
            else:
                log_msg = no_quorum_msg
                quorum_message_sent = False
                self.logger.warning(log_msg)

            if not quorum:
                if config.start_freeradius:
                    self.stop_freeradius()
                try:
                    current_master_node = multiprocessing.master_node['master']
                except KeyError:
                    current_master_node = None
                try:
                    self.switch_master_node(current_master_node=current_master_node,
                                            new_master_node=None)
                except Exception as e:
                    log_msg = _("Failed to switch master node: {error}", log=True)[1]
                    log_msg = log_msg.format(error=e)
                    self.logger.critical(log_msg)
                time.sleep(quorum_check_interval)
                continue

            # For two node clusters wait for second node to appear.
            do_master_node_election = True
            if wait_for_second_node:
                if required_votes == 1:
                    if current_votes == 1:
                        if second_node_wait_start is None:
                            second_node_wait_start = time.monotonic()
                        waited = time.monotonic() - second_node_wait_start
                        if waited < config.two_node_timeout:
                            do_master_node_election = False
                        else:
                            wait_for_second_node = False
                    else:
                        wait_for_second_node = False
                        log_msg = _("Second node is online.", log=True)[1]
                        self.logger.info(log_msg)

            # Do master node election.
            if not do_master_node_election:
                if wait_for_second_node:
                    log_msg = _("Waiting for second node...", log=True)[1]
                    self.logger.info(log_msg)
                time.sleep(quorum_check_interval)
                continue

            try:
                new_master_node = self.do_master_node_election()
            except MasterNodeElectionFailed as e:
                log_msg = str(e)
                self.logger.critical(log_msg)
                time.sleep(quorum_check_interval)
                continue
            except Exception as e:
                log_msg = _("Error in master node election method: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
                time.sleep(quorum_check_interval)
                continue

            if config.cluster_status:
                if not config.daemon_shutdown:
                    if config.start_freeradius:
                        self.start_freeradius()

            try:
                current_master_node = multiprocessing.master_node['master']
            except KeyError:
                current_master_node = None

            is_preferred_master_node = False
            if config.one_node_setup:
                self.preferred_master_node_set = True
            else:
                own_site = backend.get_object(uuid=config.site_uuid)
                preferred_master_node = own_site.get_config_parameter("preferred_master_node")
                if preferred_master_node == self.host_name:
                    is_preferred_master_node = True

            if self.master_role_settled(current_master_node,
                                        new_master_node,
                                        is_preferred_master_node):
                time.sleep(quorum_check_interval)
                continue

            while True:
                cluster_journal_files = self.get_cluster_in_journal()
                if not cluster_journal_files:
                    break
                log_msg = _("Waiting for cluster in-journal to be processed...", log=True)[1]
                self.logger.info(log_msg)
                time.sleep(1)

            # Handle preferred master node.
            if is_preferred_master_node and not self.preferred_master_node_set and config.cluster_status:
                if new_master_node == self.host_name:
                    self.preferred_master_node_set = True
                elif self.ask_for_master_role(current_master_node):
                    config.touch_node_sync_file()
                    new_master_node = self.do_master_node_election()
                    self.preferred_master_node_set = True

            try:
                self.switch_master_node(current_master_node, new_master_node)
            except Exception as e:
                log_msg = _("Failed to switch master node: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)

            time.sleep(quorum_check_interval)

    def master_role_settled(self, current_master_node, new_master_node,
        is_preferred_master_node):
        """ Whether an election left the master role where it is, and
        nothing is to be done.

        The preferred master node goes on if another node holds the role,
        to ask for it. Not if it holds the role itself: elected before
        the cluster was ready, it went through switch_master_node() once
        more in the next round, from itself to itself, and idled, racd
        and restd were started a second time (2026-12-24). """
        if current_master_node != new_master_node:
            return False
        if not is_preferred_master_node:
            return True
        if new_master_node == self.host_name:
            if config.cluster_status:
                self.preferred_master_node_set = True
            return True
        return self.preferred_master_node_set

    def ask_for_master_role(self, master_node):
        """ Ask the node that holds the master role to hand it over.

        It says no while it has jobs running that must not be interrupted --
        every management job is one of those, see
        multiprocessing.add_master_failover_blocker() -- and its answer names
        them. That is the same question the manual failover asks, see
        CommandHandler.handle_master_failover(), and it asks it of the node
        that holds the role.

        This used to ask the node that had just won the election instead. So
        the jobs of the node that was handing the role over were never asked
        about, and config.master_failover -- which stops a master from
        renewing its own vote and from marking its peers in sync -- was set
        on the incoming node, where it does the opposite of what is wanted.

        Says whether the role may be taken. Nothing is waited for: the loop
        this sits in comes round every few seconds, and a management job
        holds its blocker for as long as it runs. Waiting in here for one of
        those would stop the quorum checks, the floating IP and everything
        else in that loop for the length of a bulk change.
        """
        if not master_node:
            # Nobody holds it, so there is nobody to ask.
            return True
        if master_node == self.host_name:
            return True
        log_id = f"master-role-refused-{master_node}"
        try:
            clusterd_conn = self.get_clusterd_connection(master_node)
        except Exception as e:
            log_msg = _("Failed to get master node connection: {node}: {error}", log=True)[1]
            log_msg = log_msg.format(node=master_node, error=e)
            self.log_lasting(log_id, log_msg)
            return False
        try:
            clusterd_conn.start_master_failover()
        except Exception as e:
            # The answer carries what is blocking it, so it goes into the
            # log as it came -- but not once a second for the length of a
            # job.
            log_msg = _("Master node does not hand the role over yet: {node}: {error}", log=True)[1]
            log_msg = log_msg.format(node=master_node, error=e)
            self.log_lasting(log_id, log_msg)
            return False
        finally:
            clusterd_conn.close()
        self.forget_lasting_log(log_id)
        log_msg = _("Master node is ready to hand the role over: {node}", log=True)[1]
        log_msg = log_msg.format(node=master_node)
        self.logger.info(log_msg)
        return True

    def handle_two_node_setup(self):
        # Two node setups require some special handling if second node is down.
        if not config.two_node_setup:
            return
        if len(multiprocessing.member_nodes) > 0:
            return
        all_entries = self.get_cluster_out_journal()
        all_entries += self.get_cluster_out_journal_sessions()
        for cluster_journal_entry in all_entries:
            try:
                processed_timestamp = self.processed_journal_entries[cluster_journal_entry.journal_id]
            except KeyError:
                pass
            else:
                if cluster_journal_entry.timestamp == processed_timestamp:
                    continue
            try:
                if not cluster_journal_entry.committed:
                    continue
                processed_timestamp = cluster_journal_entry.timestamp
                if not self.check_member_nodes(cluster_journal_entry,
                                            timestamp=processed_timestamp,
                                            cache=True):
                    continue
                self.check_online_nodes(cluster_journal_entry)
            except ObjectDeleted:
                pass
            except ProcessingFailed:
                return

    def set_node_online(self, node_name):
        """ Set node online. """
        # Check if node exists and is enabled.
        result = backend.search(object_type="node",
                            attribute="name",
                            value=node_name,
                            realm=config.realm,
                            site=config.site,
                            return_type="instance")
        if not result:
            log_msg = _("Unknown node: {node}", log=True)[1]
            log_msg = log_msg.format(node=node_name)
            self.logger.warning(log_msg)
            return False
        node = result[0]
        if not node.enabled:
            return False
        # Check if node is online. If connections was broken
        # peer_nodes_set_online will be cleared.
        node_conn = self.get_node_connection(node_name)
        if not node_conn:
            return False
        if node_name in multiprocessing.peer_nodes_set_online:
            return True
        log_msg = _("Setting node online status: {node}", log=True)[1]
        log_msg = log_msg.format(node=node_name)
        self.logger.info(log_msg)
        try:
            self.node_conn.set_node_online()
        except Exception as e:
            self.node_disconnect(node_name)
            log_msg = _("Failed to set node online status: {node}: {error}", log=True)[1]
            log_msg = log_msg.format(node=node_name, error=e)
            self.logger.warning(log_msg)
            return False
        else:
            multiprocessing.peer_nodes_set_online[node_name] = True
        return True

    def start_in_journal_handler(self):
        """ Start cluster in-journal handler. """
        # Do not use connections/locks of parent process.
        multiprocessing.atfork(quiet=True)
        # Set proctitle.
        new_proctitle = f"{self.full_name} Cluster in-journal"
        setproctitle.setproctitle(new_proctitle)

        def signal_handler(_signal, frame):
            if _signal != 15:
                if _signal != 2:
                    return
            # Cleanup IPC stuff.
            multiprocessing.cleanup()
            os._exit(0)
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)

        # Update logger with new PID and daemon name.
        self.pid = os.getpid()
        log_banner = f"{self.full_name}:"
        self.logger = log.setup_logger(banner=log_banner, pid=self.pid)
        while True:
            try:
                multiprocessing.cluster_in_event.wait(timeout=3)
            except TimeoutReached:
                pass
            finally:
                multiprocessing.cluster_in_event.close()

            if config.daemon_shutdown:
                os._exit(0)
            if self.node_disabled:
                self.exit_child()

            try:
                self.handle_cluster_in_journal()
            except Exception as e:
                log_msg = _("Failed to handle cluster in-journal: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
                #config.raise_exception()

    def handle_cluster_in_journal(self):
        cluster_journal_files = self.get_cluster_in_journal()
        for journal_file in cluster_journal_files:
            # A file may show up in the glob before the writer has finished
            # filling it (during a rolling upgrade from the old two-step
            # create). Treat per-file read/decode errors as transient: log,
            # skip, and let the next iteration retry.
            try:
                raw_data = filetools.read_file(path=journal_file,
                                                compression="lz4")
                object_data = json.loads(raw_data)
            except FileNotFoundError:
                continue
            except Exception as e:
                try:
                    size = os.path.getsize(journal_file)
                except OSError:
                    size = -1
                if size == 0:
                    continue
                log_msg = _("Skipping unreadable cluster in-journal file: {file}: {error}", log=True)[1]
                log_msg = log_msg.format(file=journal_file, error=e)
                self.logger.warning(log_msg)
                continue

            action = object_data['action']
            if action == "write":
                object_id = object_data['object_id']
                object_id = oid.get(object_id)
                if object_id.object_type != "user":
                    try:
                        os.remove(journal_file)
                    except Exception as e:
                        log_msg = _("Failed to delete cluster in-journal file: {file}: {error}", log=True)[1]
                        log_msg = log_msg.format(file=journal_file, error=e)
                        self.logger.critical(log_msg)
                    continue

                # Load instance.
                try:
                    new_object = backend.get_object(object_id)
                except Exception as e:
                    log_msg = _("Failed to load new object: {object_id}: {error}", log=True)[1]
                    log_msg = log_msg.format(object_id=object_id, error=e)
                    self.logger.critical(log_msg)
                    continue

                if new_object is None:
                    log_msg = _("Cluster in-journal references missing object: {object_id}", log=True)[1]
                    log_msg = log_msg.format(object_id=object_id)
                    self.logger.warning(log_msg)
                    try:
                        os.remove(journal_file)
                    except Exception as e:
                        log_msg = _("Failed to delete cluster in-journal file: {file}: {error}", log=True)[1]
                        log_msg = log_msg.format(file=journal_file, error=e)
                        self.logger.critical(log_msg)
                    continue

                if not new_object.public_key:
                    try:
                        os.remove(journal_file)
                    except Exception as e:
                        log_msg = _("Failed to delete cluster in-journal file: {file}: {error}", log=True)[1]
                        log_msg = log_msg.format(file=journal_file, error=e)
                        self.logger.critical(log_msg)
                    continue

                try:
                    public_key = sign_key_cache.get_cache(object_id)
                except Exception as e:
                    log_msg = _("Unable to read signer cache: {object_id}: {error}", log=True)[1]
                    log_msg = log_msg.format(object_id=object_id, error=e)
                    self.logger.critical(log_msg)
                    public_key = None
                if new_object.public_key != public_key:
                    try:
                        sign_key_cache.add_cache(object_id, new_object.public_key)
                    except Exception as e:
                        log_msg = _("Unable to add signer cache: {object_id}: {error}", log=True)[1]
                        log_msg = log_msg.format(object_id=object_id, error=e)
                        self.logger.critical(log_msg)

            if action == "delete":
                object_id = object_data['object_id']
                object_id = oid.get(object_id)
                object_uuid = object_data['object_uuid']
                x_uuid = backend.get_uuid(object_id)
                if object_uuid == x_uuid:
                    if object_id.object_type == "user":
                        try:
                            public_key = sign_key_cache.get_cache(object_id)
                        except Exception as e:
                            log_msg = _("Unable to read signer cache: {object_id}: {error}", log=True)[1]
                            log_msg = log_msg.format(object_id=object_id, error=e)
                            self.logger.critical(log_msg)
                            public_key = None
                        if public_key:
                            try:
                                sign_key_cache.del_cache(object_id)
                            except Exception as e:
                                log_msg = _("Unable to add signer cache: {object_id}: {error}", log=True)[1]
                                log_msg = log_msg.format(object_id=object_id, error=e)
                                self.logger.critical(log_msg)
            try:
                os.remove(journal_file)
            except Exception as e:
                log_msg = _("Failed to delete cluster in-journal file: {file}: {error}", log=True)[1]
                log_msg = log_msg.format(file=journal_file, error=e)
                self.logger.critical(log_msg)

    def check_nsscache_sync(self):
        """ Check if nsscache sync is needed. """
        if nsscache.status():
            return
        # Not while our site is in maintenance, see hostd. The data
        # revision is still ahead after it, and that starts it then.
        if maintenance.is_active():
            return
        data_revision = config.get_data_revision()
        synced_data_revision = nsscache.get_last_synced_revision()
        if synced_data_revision == data_revision:
            return
        min_seconds = 15
        now = time.time()
        age = now - data_revision
        if age < min_seconds:
            return
        self.nsscache_sync.value = True

    def start_two_node_handler(self):
        # Do not use connections/locks of parent process.
        multiprocessing.atfork(quiet=True)
        self.node_conn = None
        try:
            self._start_two_node_handler()
        except Exception as e:
            log_msg = _("Error in two node handler: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
            #config.raise_exception()

    def _start_two_node_handler(self):
        """ Start two node handler. """
        # Set proctitle.
        new_proctitle = f"{self.full_name} Cluster two node handler"
        setproctitle.setproctitle(new_proctitle)

        def signal_handler(_signal, frame):
            if _signal != 15:
                if _signal != 2:
                    return
            multiprocessing.cleanup()
            os._exit(0)
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)

        # Update logger with new PID and daemon name.
        self.pid = os.getpid()
        log_banner = f"{self.full_name}:"
        self.logger = log.setup_logger(banner=log_banner, pid=self.pid)

        while True:
            try:
                multiprocessing.two_node_setup_event.wait(timeout=3)
            except TimeoutReached:
                pass
            finally:
                multiprocessing.two_node_setup_event.close()

            if config.daemon_shutdown:
                os._exit(0)
            if self.node_disabled:
                self.exit_child()

            self.handle_two_node_setup()

    def start_node_check_connection(self, node_name):
        """ Start cluster communication with node. """
        # Do not use connections/locks of parent process.
        multiprocessing.atfork(quiet=True)
        self.node_conn = None
        # Set proctitle.
        new_proctitle = f"{self.full_name} Cluster node check ({node_name})"
        setproctitle.setproctitle(new_proctitle)

        def signal_handler(_signal, frame):
            if _signal != 15:
                if _signal != 2:
                    return
            # Cleanup IPC stuff.
            if self.node_conn:
                self.node_conn.close()
            multiprocessing.cleanup()
            os._exit(0)
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)

        self.node_name = node_name

        # Update logger with new PID and daemon name.
        self.pid = os.getpid()
        log_banner = f"{self.full_name}:"
        self.logger = log.setup_logger(banner=log_banner, pid=self.pid)

        while True:
            if config.daemon_shutdown:
                os._exit(0)
            if self.node_disabled:
                self.exit_child()

            time.sleep(1)

            # Mark node as online on peer node.
            if not self.set_node_online(node_name):
                continue

            do_node_check = False
            if node_name not in multiprocessing.member_nodes:
                do_node_check = True

            if do_node_check:
                if not self.do_node_check(node_name):
                    try:
                        multiprocessing.ready_nodes.pop(node_name)
                    except KeyError:
                        pass
                    continue

            multiprocessing.ready_nodes[node_name] = True

            if node_name not in multiprocessing.online_nodes:
                continue

            try:
                self.handle_nsscache_sync(node_name)
            except Exception as e:
                log_msg = _("nsscache sync request failed: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)

            try:
                self.handle_radius_reload(node_name)
            except Exception as e:
                log_msg = _("Radius reload request failed: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)

            try:
                self.handle_daemon_reload(node_name)
            except Exception as e:
                log_msg = _("Daemon reload request failed: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)

    def start_node_write_connection(self, node_name):
        # Do not use connections/locks of parent process.
        multiprocessing.atfork(quiet=True)
        self.node_conn = None
        try:
            self._start_node_write_connection(node_name)
        except Exception as e:
            log_msg = _("Error in node write connection: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
            #config.raise_exception()

    def _start_node_write_connection(self, node_name):
        """ Start cluster write communication with node. """
        # Set proctitle.
        new_proctitle = f"{self.full_name} Cluster sync ({node_name})"
        setproctitle.setproctitle(new_proctitle)

        conn_even_name = self.get_conn_event_name(node_name, event_type="object")
        self.conn_event = multiprocessing.Event(conn_even_name)

        def signal_handler(_signal, frame):
            if _signal != 15:
                if _signal != 2:
                    return
            # Cleanup IPC stuff.
            self.stop_object_workers()
            if self.node_conn:
                self.node_conn.close()
            self.conn_event.unlink()
            multiprocessing.cleanup()
            os._exit(0)
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)

        self.node_name = node_name
        # Update logger with new PID and daemon name.
        self.pid = os.getpid()
        log_banner = f"{self.full_name}:"
        self.logger = log.setup_logger(banner=log_banner, pid=self.pid)

        self.start_object_workers(node_name)

        start_over= True
        while True:
            # Wait for cluster event.
            event_timeout = 0.3
            if start_over:
                event_timeout = 0.01
            try:
                self.conn_event.wait(timeout=event_timeout)
            except TimeoutReached:
                pass
            #finally:
            #    self.conn_event.close()

            if config.daemon_shutdown:
                self.stop_object_workers()
                os._exit(0)
            if self.node_disabled:
                self.stop_object_workers()
                self.exit_child()

            start_over= False
            if self.node_conn is None:
                node_conn = self.get_node_connection(node_name)
                if not node_conn:
                    continue

            if node_name not in multiprocessing.ready_nodes:
                start_over = True
                continue
            if node_name not in multiprocessing.online_nodes:
                start_over = True
                continue

            try:
                start_over = self.handle_cluster_out_journal(node_name)
            except Exception as e:
                start_over = True
                log_msg = _("Failed to handle cluster journal: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
                #config.raise_exception()

            if start_over:
                continue

            if not config.master_node:
                continue

            self.check_nsscache_sync()

    def handle_cluster_out_journal(self, node_name):
        while True:
            try:
                written_entries = self.process_cluster_journal(node_name)
            except ProcessingFailed:
                return True
            except Exception as e:
                log_msg = _("Error processing cluster journal: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
                #config.raise_exception()
                return True
            if not self.member_candidate:
                break
            if len(written_entries) <= 10:
                break
        if self.member_candidate:
            multiprocessing.pause_writes.append(self.pid)
            try:
                try:
                    self.process_cluster_journal(node_name)
                except ProcessingFailed:
                    return True
                except Exception as e:
                    log_msg = _("Error processing cluster journal: {error}", log=True)[1]
                    log_msg = log_msg.format(error=e)
                    self.logger.critical(log_msg)
                    #config.raise_exception()
                    return True
                # Update data revision on peer.
                if config.master_node:
                    try:
                        remote_data_revision = self.node_conn.get_data_revision()
                    except Exception as e:
                        self.node_disconnect(node_name)
                        log_msg = _("Failed to get data revision: {node}: {error}", log=True)[1]
                        log_msg = log_msg.format(node=node_name, error=e)
                        self.logger.warning(log_msg)
                        return True
                    local_data_revision = config.get_data_revision()
                    if remote_data_revision < local_data_revision:
                        result = backend.search(object_type="data_revision",
                                                attribute="uuid",
                                                value="*",
                                                return_type="oid")
                        if result:
                            object_id = result[0]
                            object_config = backend.read_config(object_id)
                            object_config = object_config.copy()
                            try:
                                self.node_conn.write(object_id.full_oid,
                                                    object_config,
                                                    full_data_update=True,
                                                    full_index_update=True)
                            except (ConnectionTimeout, ConnectionError, ConnectionQuit) as e:
                                self.node_disconnect(node_name)
                                log_msg = _("Failed to send object: {node}: {object_id}: {error}", log=True)[1]
                                log_msg = log_msg.format(node=node_name, object_id=object_id, error=e)
                                self.logger.warning(log_msg)
                                return True
                            except Exception as e:
                                self.node_disconnect(node_name)
                                enabled_nodes = self.get_enabled_nodes()
                                if node_name not in enabled_nodes:
                                    os._exit(0)
                                log_msg = _("Error sending object: {node}: {object_id}: {error}", log=True)[1]
                                log_msg = log_msg.format(node=node_name, object_id=object_id, error=e)
                                self.logger.warning(log_msg)
                                return True
            finally:
                multiprocessing.pause_writes.remove(self.pid)

            # Add node to cluster member nodes.
            self.member_candidate = False
            multiprocessing.member_nodes[node_name] = True
            self.node_sync_set = False
            log_msg = _("Node joined the cluster: {node}", log=True)[1]
            log_msg = log_msg.format(node=node_name)
            self.logger.info(log_msg)
            # A node the LDAP load balancer can send requests to now.
            self.reload_haproxy()

    def start_node_sessions_connection(self, node_name):
        # Do not use connections/locks of parent process.
        multiprocessing.atfork(quiet=True)
        self.node_conn = None
        try:
            self._start_node_sessions_connection(node_name)
        except Exception as e:
            log_msg = _("Error in node sessions connection: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
            #config.raise_exception()

    def _start_node_sessions_connection(self, node_name):
        """ Start cluster sessions communication with node (coordinator). """
        # Set proctitle.
        new_proctitle = f"{self.full_name} Cluster sessions sync ({node_name})"
        setproctitle.setproctitle(new_proctitle)

        self.min_written_nodes = True

        conn_even_name = self.get_conn_event_name(node_name, event_type="session")
        self.conn_event = multiprocessing.Event(conn_even_name)

        # Number of session sync workers per node.
        session_worker_count = get_cluster_write_procs()
        worker_queues = []
        worker_procs = []
        # Memo of recently dispatched entries -> push timestamp. Prevents
        # the same entry being shoveled to multiple workers while one is
        # still processing it. TTL-based so a crashed/stuck worker doesn't
        # block the entry forever -- after PUSHED_TTL seconds we forget
        # and the dispatcher re-pushes (the next get_journal_entries_to_
        # process() call will re-surface it as long as no node has acked).
        # Memory is naturally bounded by push-rate * TTL.
        worker_pushed = {}
        PUSHED_TTL = 60.0

        def signal_handler(_signal, frame):
            if _signal != 15:
                if _signal != 2:
                    return
            for p in worker_procs:
                try:
                    p.terminate()
                    p.join(timeout=2)
                except Exception:
                    pass
            for q in worker_queues:
                try:
                    q.unlink()
                except Exception:
                    pass
            self.conn_event.unlink()
            multiprocessing.cleanup()
            os._exit(0)
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)

        self.node_name = node_name
        # Update logger with new PID and daemon name.
        self.pid = os.getpid()
        log_banner = f"{self.full_name}:"
        self.logger = log.setup_logger(banner=log_banner, pid=self.pid)

        # Start session sync workers.
        for i in range(session_worker_count):
            queue_name = f"sessions-{node_name}-{i}"
            # Use empty identifier so coordinator and worker share the
            # same POSIX queue name (default generates a random UUID).
            q = multiprocessing.MessageQueue(queue_name, identifier="")
            worker_queues.append(q)
            proc = multiprocessing.start_process(
                name=f"{self.name}-session-worker-{i}",
                target=self._session_sync_worker,
                target_args=(node_name, i, queue_name),
                join=False)
            worker_procs.append(proc)

        worker_idx = 0
        start_over = True
        while True:
            # Wait for cluster event.
            event_timeout = 0.3
            if start_over:
                event_timeout = 0.01
            try:
                self.conn_event.wait(timeout=event_timeout)
            except TimeoutReached:
                pass

            if config.daemon_shutdown:
                break
            if self.node_disabled:
                break

            # Respawn dead workers.
            for i, p in enumerate(worker_procs):
                if p.is_alive():
                    continue
                p.join()
                log_msg = _("Session sync worker {idx} died for {node}, respawning.", log=True)[1]
                log_msg = log_msg.format(idx=i, node=node_name)
                self.logger.warning(log_msg)
                queue_name = f"sessions-{node_name}-{i}"
                new_p = multiprocessing.start_process(
                    name=f"{self.name}-session-worker-{i}",
                    target=self._session_sync_worker,
                    target_args=(node_name, i, queue_name),
                    join=False)
                worker_procs[i] = new_p

            start_over = False

            if node_name not in multiprocessing.ready_nodes:
                start_over = True
                continue
            if node_name not in multiprocessing.online_nodes:
                start_over = True
                continue

            # Get entries and distribute to workers round-robin.
            try:
                entries = self.get_journal_entries_to_process(node_name, sessions=True)
            except Exception as e:
                start_over = True
                log_msg = _("Failed to get session journal entries: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
                continue

            now = time.time()
            # Drop expired memos so size stays bounded by push-rate * TTL.
            worker_pushed = {
                k: v for k, v in worker_pushed.items()
                if now - v < PUSHED_TTL
            }
            for entry in entries:
                entry_id = f"{entry.journal_id}.{entry.timestamp}"
                # Skip if we pushed this entry recently -- worker probably
                # still has it in flight.
                if entry_id in worker_pushed:
                    continue
                q = worker_queues[worker_idx % session_worker_count]
                try:
                    q.send(entry.journal_id)
                except Exception as e:
                    log_msg = _("Failed to send journal entry to worker: {error}", log=True)[1]
                    log_msg = log_msg.format(error=e)
                    self.logger.warning(log_msg)
                else:
                    worker_pushed[entry_id] = now
                worker_idx += 1

        # Cleanup workers.
        for p in worker_procs:
            try:
                p.terminate()
                p.join(timeout=2)
            except Exception:
                pass
        for q in worker_queues:
            try:
                q.unlink()
            except Exception:
                pass
        self.exit_child()

    def _session_sync_worker(self, node_name, worker_idx, queue_name):
        """ Session sync worker: owns its own node connection. """
        multiprocessing.atfork(quiet=True)
        new_proctitle = f"{self.full_name} Session worker {worker_idx} ({node_name})"
        setproctitle.setproctitle(new_proctitle)

        self.node_name = node_name
        self.node_conn = None
        self.pid = os.getpid()
        log_banner = f"{self.full_name}:"
        self.logger = log.setup_logger(banner=log_banner, pid=self.pid)

        def signal_handler(_signal, frame):
            if _signal != 15:
                if _signal != 2:
                    return
            if self.node_conn:
                self.node_conn.close()
            multiprocessing.cleanup()
            os._exit(0)
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)

        q = multiprocessing.MessageQueue(queue_name, identifier="")

        send_failed = False
        while True:
            if config.daemon_shutdown:
                break

            # Receive journal entry ID from coordinator.
            if not send_failed:
                try:
                    journal_id = q.recv(timeout=1)
                except TimeoutReached:
                    continue
                except Exception as e:
                    log_msg = _("Session worker {idx}: queue error: {error}", log=True)[1]
                    log_msg = log_msg.format(idx=worker_idx, error=e)
                    self.logger.warning(log_msg)
                    continue

            # Ensure we have a connection.
            if self.node_conn is None:
                node_conn = self.get_node_connection(node_name)
                if not node_conn:
                    time.sleep(0.1)
                    continue

            # Get the single journal entry.
            cluster_journal_entry = ClusterJournalEntry(journal_id=journal_id,
                                                        journal_dir=SESSIONS_JOURNAL_DIR)
            try:
                if not cluster_journal_entry.committed:
                    # Done with this id (not ready yet) -- next iter must
                    # recv a new one, else we'd spin on the same id while
                    # send_failed stays True.
                    send_failed = False
                    continue
                cluster_journal_entry.lock(write=False)
            except ObjectDeleted:
                send_failed = False
                continue
            # Check if cluster entry was already processed.
            try:
                if node_name in cluster_journal_entry.get_nodes():
                    if self.check_member_nodes(cluster_journal_entry):
                        self.check_online_nodes(cluster_journal_entry)
                    send_failed = False
                    continue
            finally:
                cluster_journal_entry.release()
            # Try to process cluster journal entry.
            try:
                self.process_cluster_out_journal(node_name, [cluster_journal_entry])
            except ProcessingFailed as e:
                log_msg = _("Session worker {idx}: processing failed: {error}", log=True)[1]
                log_msg = log_msg.format(idx=worker_idx, error=e)
                self.logger.warning(log_msg)
                self.node_conn = None
                send_failed = True
            except Exception as e:
                log_msg = _("Session worker {idx}: error: {error}", log=True)[1]
                log_msg = log_msg.format(idx=worker_idx, error=e)
                self.logger.critical(log_msg)
                self.node_conn = None
                send_failed = True
            else:
                send_failed = False

        os._exit(0)

    def start_node_states_sync_connection(self, node_name):
        # Do not use connections/locks of parent process.
        multiprocessing.atfork(quiet=True)
        self.node_conn = None
        try:
            self._start_node_states_sync_connection(node_name)
        except Exception as e:
            log_msg = _("Error in node states sync connection: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
            #config.raise_exception()

    def _start_node_states_sync_connection(self, node_name):
        """ Start cluster states sync communication with node. """
        # Set proctitle.
        new_proctitle = f"{self.full_name} Cluster states sync ({node_name})"
        setproctitle.setproctitle(new_proctitle)

        conn_even_name = self.get_conn_event_name(node_name, event_type="states_sync")
        self.conn_event = multiprocessing.Event(conn_even_name)

        def signal_handler(_signal, frame):
            if _signal != 15:
                if _signal != 2:
                    return
            # Cleanup IPC stuff.
            if self.node_conn:
                self.node_conn.close()
            self.conn_event.unlink()
            multiprocessing.cleanup()
            os._exit(0)
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)

        self.node_name = node_name
        # Update logger with new PID and daemon name.
        self.pid = os.getpid()
        log_banner = f"{self.full_name}:"
        self.logger = log.setup_logger(banner=log_banner, pid=self.pid)

        start_over= True
        while True:
            # Wait for cluster event.
            event_timeout = 0.3
            if start_over:
                event_timeout = 0.01
            try:
                self.conn_event.wait(timeout=event_timeout)
            except TimeoutReached:
                pass
            #finally:
            #    self.conn_event.close()

            if config.daemon_shutdown:
                os._exit(0)
            if self.node_disabled:
                self.exit_child()

            start_over= False
            if self.node_conn is None:
                node_conn = self.get_node_connection(node_name)
                if not node_conn:
                    continue

            if node_name not in multiprocessing.ready_nodes:
                start_over = True
                continue
            if node_name not in multiprocessing.online_nodes:
                start_over = True
                continue

            try:
                self.process_states(node_name)
            except Exception as e:
                start_over = True
                log_msg = _("Failed to handle cluster states sync journal: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                #config.raise_exception()

    def start_node_last_used_connection(self, node_name):
        # Do not use connections/locks of parent process.
        multiprocessing.atfork(quiet=True)
        self.node_conn = None
        try:
            self._start_node_last_used_connection(node_name)
        except Exception as e:
            log_msg = _("Error in node last used write connection: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
            #config.raise_exception()

    def _start_node_last_used_connection(self, node_name):
        """ Start cluster last used communication with node. """
        # Set proctitle.
        new_proctitle = f"{self.full_name} Cluster last used sync ({node_name})"
        setproctitle.setproctitle(new_proctitle)

        conn_even_name = self.get_conn_event_name(node_name, event_type="last_used")
        self.conn_event = multiprocessing.Event(conn_even_name)

        def signal_handler(_signal, frame):
            if _signal != 15:
                if _signal != 2:
                    return
            # Cleanup IPC stuff.
            if self.node_conn:
                self.node_conn.close()
            self.conn_event.unlink()
            multiprocessing.cleanup()
            os._exit(0)
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)

        self.node_name = node_name
        # Update logger with new PID and daemon name.
        self.pid = os.getpid()
        log_banner = f"{self.full_name}:"
        self.logger = log.setup_logger(banner=log_banner, pid=self.pid)

        start_over= True
        while True:
            # Wait for cluster event.
            event_timeout = 0.3
            if start_over:
                event_timeout = 0.01
            try:
                self.conn_event.wait(timeout=event_timeout)
            except TimeoutReached:
                pass
            #finally:
            #    self.conn_event.close()

            if config.daemon_shutdown:
                os._exit(0)
            if self.node_disabled:
                self.exit_child()

            start_over= False
            if self.node_conn is None:
                node_conn = self.get_node_connection(node_name)
                if not node_conn:
                    continue

            if node_name not in multiprocessing.ready_nodes:
                start_over = True
                continue
            if node_name not in multiprocessing.online_nodes:
                start_over = True
                continue

            try:
                self.process_last_used(node_name)
            except Exception as e:
                start_over = True
                log_msg = _("Failed to handle cluster last used journal: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                #config.raise_exception()

    def get_journal_entries_to_process(self, node_name, sessions=False):
        entries_to_process = []
        if sessions:
            all_entries = self.get_cluster_out_journal_sessions()
        else:
            all_entries = self.get_cluster_out_journal()
        for cluster_journal_entry in all_entries:
            try:
                if not cluster_journal_entry.committed:
                    break
                try:
                    cluster_journal_entry.lock(write=False)
                except ObjectDeleted:
                    continue
                try:
                    if node_name in cluster_journal_entry.get_nodes():
                        # Check if object was written to member nodes.
                        if self.check_member_nodes(cluster_journal_entry):
                            # Check if object was written to all online nodes.
                            self.check_online_nodes(cluster_journal_entry)
                        continue
                finally:
                    cluster_journal_entry.release()
                entries_to_process.append(cluster_journal_entry)
            except ObjectDeleted:
                pass
        return entries_to_process

    def start_object_workers(self, node_name):
        """ Start the processes that write objects to one peer.

        A peer writes an object away before it answers, and one connection
        carries one object at a time, so a bulk change crossed over at the
        speed of a single write: 61ms of the 81ms an entry cost were the
        peer working, against 0.13ms for the round trip to it. With a
        connection each they write at once, the way the session workers
        already do.

        The work goes over one queue that all of them read, so whoever is
        free takes the next entry and no entry goes to two of them. The
        session workers have a queue each and no answer at all, and pay
        for that with a memo of what they pushed; here the answers are
        needed anyway, to know when an object type is through.
        """
        self.object_worker_count = get_cluster_write_procs()
        if self.object_worker_count < 2:
            # One is the way it was before there were any: this process
            # writes the entries itself, in the order it read them.
            log_msg = _("Writing cluster journal without workers: {node}", log=True)[1]
            log_msg = log_msg.format(node=node_name)
            self.logger.info(log_msg)
            return
        self.object_work_queue = multiprocessing.MessageQueue(
                                    f"objects-{node_name}-work", identifier="")
        self.object_result_queue = multiprocessing.MessageQueue(
                                    f"objects-{node_name}-result", identifier="")
        self.object_workers = []
        for worker_idx in range(self.object_worker_count):
            self.object_workers.append(self.start_object_worker(node_name,
                                                                worker_idx))
        log_msg = _("Started {count} cluster write workers: {node}", log=True)[1]
        log_msg = log_msg.format(count=self.object_worker_count, node=node_name)
        self.logger.info(log_msg)

    def start_object_worker(self, node_name, worker_idx):
        """ Start one of them. """
        return multiprocessing.start_process(
                            name=f"{self.name}-object-worker-{worker_idx}",
                            target=self._object_sync_worker,
                            target_args=(node_name, worker_idx),
                            join=False)

    def ensure_object_workers(self, node_name):
        """ Start a worker again if one of them is gone. """
        for worker_idx, proc in enumerate(self.object_workers):
            if proc.is_alive():
                continue
            proc.join()
            log_msg = _("Cluster write worker {idx} died for {node}, respawning.", log=True)[1]
            log_msg = log_msg.format(idx=worker_idx, node=node_name)
            self.logger.warning(log_msg)
            self.object_workers[worker_idx] = self.start_object_worker(node_name,
                                                                    worker_idx)

    def stop_object_workers(self):
        """ Take the workers and their queues down. """
        for proc in self.object_workers:
            try:
                proc.terminate()
                proc.join(timeout=2)
            except Exception:
                pass
        self.object_workers = []
        for queue in [self.object_work_queue, self.object_result_queue]:
            if queue is None:
                continue
            try:
                queue.unlink()
            except Exception:
                pass
        self.object_work_queue = None
        self.object_result_queue = None

    def get_object_type_blocks(self, entries_to_process):
        """ The entries in runs of one object type, in the order given.

        get_cluster_out_journal() hands them over in the order of
        config.object_add_order, so this only has to find where one type
        ends. Everything of one type may go over at once; the next type
        waits.
        """
        blocks = []
        for cluster_journal_entry in entries_to_process:
            object_type = cluster_journal_entry.sort_object_type
            if blocks and blocks[-1][0] == object_type:
                blocks[-1][1].append(cluster_journal_entry)
                continue
            blocks.append((object_type, [cluster_journal_entry]))
        return blocks

    def process_cluster_out_journal_in_workers(self, node_name,
        entries_to_process):
        """ Hand the entries to the workers, one object type at a time. """
        self.ensure_object_workers(node_name)
        written_entries = []
        for object_type, block in self.get_object_type_blocks(entries_to_process):
            # Once for the whole block instead of once per entry, and here
            # and not in a worker, because it is the same node object every
            # one of them would write. The entries of the trash have no
            # object type here, and what they carry can be a tree object,
            # so that block is taken to hold one.
            if config.master_node:
                if object_type is None \
                or object_type in config.tree_object_types:
                    try:
                        self.unset_node_sync(node_name)
                    except Exception:
                        raise ProcessingFailed() from None
            written_entries += self.process_object_block(node_name, block)
        return written_entries

    def process_object_block(self, node_name, block):
        """ Give the workers one object type and wait for all of it.

        Nothing of the next type goes out before the last entry of this one
        came back, which is what keeps a token from reaching the peer
        before its user.
        """
        written_entries = []
        pushed = 0
        seen = 0
        failed = 0
        first_error = None
        # Which block an answer belongs to. A block that was given up on
        # can leave answers behind, and counting one of those towards the
        # next block would let that block look finished while entries of
        # it are still being written -- and then the object type after it
        # would start too early, which is the one thing this must not do.
        self.object_block_counter += 1
        block_id = self.object_block_counter

        def drain(timeout=0):
            """ Take what came back. """
            nonlocal seen, failed, first_error
            drained = 0
            while True:
                x_timeout = timeout if drained == 0 else 0
                try:
                    msg = self.object_result_queue.recv(timeout=x_timeout)
                except TimeoutReached:
                    break
                except (QueueClosed, ExitOnSignal):
                    break
                except Exception as e:
                    log_msg = _("Cluster write result error: {error}", log=True)[1]
                    log_msg = log_msg.format(error=e)
                    self.logger.warning(log_msg)
                    break
                if msg is None:
                    break
                drained += 1
                if msg.get("block_id") != block_id:
                    continue
                seen += 1
                if msg.get("failed"):
                    failed += 1
                    # The first reason stands for the block. All the workers
                    # run into the same thing at the same moment, so saying
                    # it once is saying it.
                    if first_error is None:
                        first_error = msg.get("error")
                object_id = msg.get("object_id")
                if object_id:
                    written_entries.append(object_id)
                journal_id = msg.get("journal_id")
                timestamp = msg.get("timestamp")
                if journal_id and timestamp:
                    self.processed_journal_entries[journal_id] = timestamp
            return drained

        for cluster_journal_entry in block:
            try:
                self.object_work_queue.send({
                            'block_id'      : block_id,
                            'journal_id'    : cluster_journal_entry.journal_id,
                            'journal_dir'   : cluster_journal_entry.journal_dir,
                            'epoch'         : cluster_journal_entry._epoch,
                            })
            except Exception as e:
                log_msg = _("Failed to send journal entry to worker: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                failed += 1
                if first_error is None:
                    first_error = str(e)
                break
            pushed += 1
            drain()

        # Ten seconds without a single answer, at half a second a look. A
        # worker takes one entry at a time, so one that dies takes that one
        # with it and no answer for it is ever sent -- waiting for all of
        # them to die first would mean waiting while the others sit idle.
        quiet_rounds = 0
        while seen < pushed:
            if drain(timeout=0.5) > 0:
                quiet_rounds = 0
                continue
            quiet_rounds += 1
            alive = sum(1 for x in self.object_workers if x.is_alive())
            dead = len(self.object_workers) - alive
            outstanding = pushed - seen
            if alive > 0:
                if dead < outstanding:
                    continue
                if quiet_rounds < 20:
                    continue
            drain()
            lost = pushed - seen
            if lost > 0:
                failed += lost
                if first_error is None:
                    first_error = _("worker gone")
                log_msg = _("Lost {count} journal entries: {dead} cluster write worker(s) gone.", log=True)[1]
                log_msg = log_msg.format(count=lost, dead=dead)
                self.logger.warning(log_msg)
            break

        if failed:
            # Nothing of this block may be left waiting to be picked up:
            # a worker taking it later would be writing an object type the
            # journal has moved on from. The entries keep their place in
            # the journal and come round again.
            self.drop_object_work()
            # One line for the block, not one per entry and per worker: a
            # peer that turns entries away turns all of them away, and with
            # eight workers asking that was eight warnings apiece.
            log_msg = _("Failed to write {failed} of {pushed} journal entries to node: {node}: {error}", log=True)[1]
            log_msg = log_msg.format(failed=failed, pushed=pushed,
                                    node=node_name, error=first_error)
            self.logger.warning(log_msg)
            # And the next object type does not start on a peer we are not
            # sure about.
            msg = _("Failed to write journal entries to node: {node}")
            msg = msg.format(node=node_name)
            raise ProcessingFailed(msg)

        return written_entries

    def drop_object_work(self):
        """ Throw away what is still waiting in the work queue. """
        while True:
            try:
                msg = self.object_work_queue.recv(timeout=0)
            except TimeoutReached:
                return
            except Exception:
                return
            if msg is None:
                return

    def _object_sync_worker(self, node_name, worker_idx):
        """ Object sync worker: owns its own node connection.

        Every turn ends in exactly one answer, whatever happened, or the
        process that handed the entry over waits for one that is never
        coming.
        """
        multiprocessing.atfork(quiet=True)
        new_proctitle = f"{self.full_name} Object worker {worker_idx} ({node_name})"
        setproctitle.setproctitle(new_proctitle)

        self.node_name = node_name
        self.node_conn = None
        self.pid = os.getpid()
        log_banner = f"{self.full_name}:"
        self.logger = log.setup_logger(banner=log_banner, pid=self.pid)
        # The list came along with the fork and holds our siblings. A
        # worker writes the entry it was given and hands none on.
        self.object_workers = []

        def signal_handler(_signal, frame):
            if _signal != 15:
                if _signal != 2:
                    return
            if self.node_conn:
                self.node_conn.close()
            multiprocessing.cleanup()
            os._exit(0)
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)

        work_queue = multiprocessing.MessageQueue(f"objects-{node_name}-work",
                                                identifier="")
        result_queue = multiprocessing.MessageQueue(f"objects-{node_name}-result",
                                                identifier="")

        parent_pid = os.getppid()

        while True:
            if config.daemon_shutdown:
                break
            if os.getppid() != parent_pid:
                # The process that hands the entries over is gone, so
                # nobody is waiting for an answer any more. Ending here is
                # what keeps a connection to the peer from being held by a
                # process nothing knows about.
                log_msg = _("Object worker {idx} ending: the process that started it is gone.", log=True)[1]
                log_msg = log_msg.format(idx=worker_idx)
                self.logger.warning(log_msg)
                break
            try:
                msg = work_queue.recv(timeout=1)
            except TimeoutReached:
                continue
            except (QueueClosed, ExitOnSignal):
                break
            except Exception as e:
                log_msg = _("Object worker {idx}: queue error: {error}", log=True)[1]
                log_msg = log_msg.format(idx=worker_idx, error=e)
                self.logger.warning(log_msg)
                continue
            if msg is None:
                continue
            result = self.handle_object_work(node_name, worker_idx, msg)
            try:
                result_queue.send(result)
            except (QueueClosed, ExitOnSignal):
                break
            except Exception as e:
                log_msg = _("Object worker {idx}: failed to answer: {error}", log=True)[1]
                log_msg = log_msg.format(idx=worker_idx, error=e)
                self.logger.warning(log_msg)

        os._exit(0)

    def handle_object_work(self, node_name, worker_idx, msg):
        """ Write one journal entry to the peer and say how it went. """
        journal_id = msg['journal_id']
        result = {
                'block_id'      : msg['block_id'],
                'journal_id'    : journal_id,
                'failed'        : False,
                'error'         : None,
                'object_id'     : None,
                'timestamp'     : None,
                }
        if self.node_conn is None:
            node_conn = self.get_node_connection(node_name)
            if not node_conn:
                result['failed'] = True
                result['error'] = _("no connection to the node")
                return result
        # The generation of the entry the other side was looking at, so a
        # write of an entry that has been superseded since does not put its
        # markers into the new one.
        cluster_journal_entry = ClusterJournalEntry(journal_id=journal_id,
                                                journal_dir=msg['journal_dir'],
                                                epoch=msg['epoch'])
        try:
            written_entries = self.process_cluster_out_journal(node_name,
                                                [cluster_journal_entry],
                                                unsync_status_set=True)
        except MasterNodeWrite as e:
            # The peer holds the master role. Its connection is good and
            # stays, and nothing is said here: all the workers are hitting
            # the same wall at the same moment, and the one that handed the
            # entries over says it once for the lot of them.
            result['failed'] = True
            result['error'] = str(e)
            return result
        except ProcessingFailed as e:
            self.node_conn = None
            result['failed'] = True
            result['error'] = str(e)
            return result
        except Exception as e:
            log_msg = _("Object worker {idx}: error: {error}", log=True)[1]
            log_msg = log_msg.format(idx=worker_idx, error=e)
            self.logger.critical(log_msg)
            self.node_conn = None
            result['failed'] = True
            result['error'] = str(e)
            return result
        if written_entries:
            # A string, because the answer goes over a queue as json.
            result['object_id'] = written_entries[0].full_oid
        try:
            result['timestamp'] = self.processed_journal_entries[journal_id]
        except KeyError:
            pass
        return result

    def peer_is_master_node(self, node_name):
        """ Whether this peer holds the master role.

        Only some of what is here is refused by a peer that holds it, and
        asking anyway got one refusal per entry, one per entry and worker
        once there were workers. Which entries those are is what the
        caller sorts out, see entry_for_master_node().
        """
        if config.master_node:
            return False
        try:
            master_node = multiprocessing.master_node['master']
        except KeyError:
            return False
        return master_node == node_name

    def entry_for_master_node(self, cluster_journal_entry):
        """ Whether the node that holds the master role takes this entry.

        It says so itself, in cluster1.py: it refuses a tree object whose
        OID is not the OID of the peer that sends it. So two things go to
        it.

        Everything that is not a tree object. A used SOTP, a session, a
        last-used stamp: these are written wherever they happen, and the
        master needs them like every other node.

        And our own node object, which is the exception the master makes
        for a tree object. backupd writes it, for the last_backup stamp of
        the node it just backed up.

        The same predicate as over there, turned around, so the two cannot
        drift apart.
        """
        if cluster_journal_entry.object_type not in config.tree_object_types:
            return True
        return cluster_journal_entry.object_uuid == config.uuid

    def process_cluster_journal(self, node_name):
        """ Process cluster journal. """
        written_entries = []
        log_id = f"peer-is-master-{node_name}"
        # Only where the peer really does not hold the role any more.
        # Unconditionally, this cleared the throttle of the message below
        # on every round, so the two took turns several times a second for
        # as long as anything was stuck.
        if not self.peer_is_master_node(node_name):
            if self.forget_lasting_log(log_id):
                log_msg = _("Node does not hold the master role anymore, writing objects to it again: {node}", log=True)[1]
                log_msg = log_msg.format(node=node_name)
                self.logger.info(log_msg)
        last_journal_ids = None
        while True:
            entries_to_process = self.get_journal_entries_to_process(node_name)
            if not entries_to_process:
                break
            # The same entries as the round before: none of them got
            # done. Asked again at once, this went on without a pause
            # and took the CPU (an entry that could not mark the node
            # done, see ClusterEntry.find_epoch()). The next round comes
            # with the next event or poll of the caller.
            journal_ids = {x.journal_id for x in entries_to_process}
            if journal_ids == last_journal_ids:
                log_id = f"journal-not-done-{node_name}"
                log_msg = _("Cluster journal entries not done after a round, trying again later: {node}: {count}", log=True)[1]
                log_msg = log_msg.format(node=node_name, count=len(journal_ids))
                self.log_lasting(log_id, log_msg)
                break
            last_journal_ids = journal_ids
            if self.peer_is_master_node(node_name):
                # What the master takes goes to it, the rest stays. It has
                # to be sorted here and not simply sent, because an entry
                # only leaves the journal once every member node has it:
                # one the master refuses would sit here for good.
                entries_for_master = []
                entries_that_stay = 0
                for x_entry in entries_to_process:
                    if self.entry_for_master_node(x_entry):
                        entries_for_master.append(x_entry)
                        continue
                    entries_that_stay += 1
                if not entries_for_master:
                    # Said here and not before the scan, so nothing is
                    # said where there is nothing to say: a node that is
                    # not master has an empty journal most of the time,
                    # and that is the ordinary state.
                    #
                    # It is a warning because of what it means where it
                    # does happen: this node is holding changes to tree
                    # objects that the node with the master role has not
                    # got, and nothing here will ever hand them over.
                    # Somebody has to put that right.
                    log_msg = _("Node is master node, {count} object(s) of ours stay in the journal: {node}", log=True)[1]
                    log_msg = log_msg.format(count=entries_that_stay,
                                            node=node_name)
                    self.log_lasting(log_id, log_msg)
                    break
                entries_to_process = entries_for_master
            if self.object_workers:
                written_entries = self.process_cluster_out_journal_in_workers(
                                            node_name, entries_to_process)
            else:
                written_entries = self.process_cluster_out_journal(node_name,
                                                        entries_to_process)

        if config.master_node:
            if not config.master_failover:
                if written_entries or self.node_sync_set is False:
                    sync_time = time.time()
                    config.touch_node_sync_file(sync_time)
                    # Mark node as in sync (tree objects).
                    try:
                        self.set_node_sync(node_name, sync_time-300)
                    except Exception:
                        raise ProcessingFailed() from None
                    self.node_sync_set = True
        return written_entries

    def process_cluster_out_journal(self, node_name, entries_to_process,
        unsync_status_set=False):
        """ Process cluster journal.

        unsync_status_set: the peer has already been marked out of sync for
        this round of entries. A worker that is handed one entry at a time
        gets this, because the process that hands them out does it once for
        the whole round instead of once per entry.
        """
        log_msg = _("Handling cluster out journal: {node}", log=True)[1]
        log_msg = log_msg.format(node=node_name)
        self.logger.debug(log_msg)
        written_entries = []
        for cluster_journal_entry in entries_to_process:
            node_conn = self.node_conn
            if node_conn is None:
                msg = _("No node connection.")
                raise ProcessingFailed(msg)
            try:
                object_id = cluster_journal_entry.object_id
                if object_id:
                    object_id = oid.get(object_id)
                processed_timestamp = cluster_journal_entry.timestamp
                object_uuid = cluster_journal_entry.object_uuid
                actions = cluster_journal_entry.get_actions(node_name)
                object_written = False
                for action in actions:
                    action_kwargs = actions[action]['kwargs']
                    action_committer = actions[action]['committer']
                    # Mark node as out of sync (tree objects).
                    if config.master_node:
                        if object_id:
                            if object_id.object_type in config.tree_object_types:
                                if not unsync_status_set:
                                    unsync_status_set = True
                                    try:
                                        self.unset_node_sync(node_name)
                                    except Exception:
                                        self.check_member_nodes(cluster_journal_entry)
                                        raise ProcessingFailed() from None
                    # Write object to peer.
                    if action == "write":
                        if object_written:
                            action_committer()
                        else:
                            object_config = backend.read_config(object_id)
                            # Remove outdated cluster journal entry.
                            if not object_config:
                                try:
                                    cluster_journal_entry.add_node(node_name)
                                except ObjectDeleted:
                                    pass
                                if self.check_member_nodes(cluster_journal_entry):
                                    self.check_online_nodes(cluster_journal_entry)
                                continue
                            object_config = object_config.decrypt(config.master_key)
                            # Send node disable command to node.
                            if object_id == node_conn.peer.oid:
                                try:
                                    node_object = backend.get_instance_from_oid(object_id, object_config)
                                except Exception as e:
                                    log_msg = _("Failed to load node object: {object_id}: {e}", log=True)[1]
                                    log_msg = log_msg.format(object_id=object_id, e=e)
                                    self.logger.critical(log_msg)
                                else:
                                    if not node_object.enabled:
                                        try:
                                            node_conn.disable_node()
                                        except Exception as e:
                                            try:
                                                node_conn.close()
                                            except Exception:
                                                pass
                                            try:
                                                node_conn = self.get_clusterd_connection(node_name)
                                            except Exception as e:
                                                log_msg = _("Failed to get node disable connection: {node}: {error}", log=True)[1]
                                                log_msg = log_msg.format(node=node_name, error=e)
                                                self.logger.warning(log_msg)
                                            else:
                                                self.node_conn = None
                                                try:
                                                    node_conn.disable_node()
                                                except Exception as e:
                                                    log_msg = _("Failed to disable node: {node}: {error}", log=True)[1]
                                                    log_msg = log_msg.format(node=node_name, error=e)
                                                    self.logger.warning(log_msg)
                                        finally:
                                            node_conn.close()
                                        self.node_leave(node_name)
                                        multiprocessing.cleanup()
                                        os._exit(0)

                            # Only the log message below says the
                            # checksum, and that one is a debug message,
                            # so asking the index for it is work nobody
                            # sees unless debugging is on.
                            object_checksum = None
                            if config.debug_enabled or config.loglevel == "DEBUG":
                                object_checksum = backend.get_checksum(object_id)
                            # With the object type, because without it
                            # get_last_used() searches the index for the
                            # oid of the uuid just to learn the type --
                            # and we are holding the oid. That search was
                            # about as much of the time of working through
                            # the journal as sending the objects was.
                            object_last_used = backend.get_last_used(object_uuid,
                                            object_type=object_id.object_type)
                            acl_journal_committer, \
                            acl_journal = cluster_journal_entry.get_acl_journal(node_name)
                            index_journal_committer, \
                            index_journal = cluster_journal_entry.get_index_journal(node_name)
                            failed_nodes = cluster_journal_entry.get_failed_nodes()
                            if object_id.object_type in config.flat_object_types:
                                acl_journal = None
                                index_journal = None
                                use_acl_journal = False
                                use_index_journal = False
                                full_acl_update = True
                                full_index_update = True
                            elif node_name in failed_nodes:
                                acl_journal = None
                                index_journal = None
                                use_acl_journal = False
                                use_index_journal = False
                                full_acl_update = True
                                full_index_update = True
                            # Nodes need always full update because node objects
                            # are changed on secondary nodes (enable/disable).
                            elif object_id.object_type == "node":
                                acl_journal = None
                                index_journal = None
                                use_acl_journal = False
                                use_index_journal = False
                                full_acl_update = True
                                full_index_update = True
                            else:
                                full_acl_update = cluster_journal_entry.full_acl_update
                                full_index_update = cluster_journal_entry.full_index_update
                                if full_acl_update:
                                    use_acl_journal = False
                                else:
                                    use_acl_journal = True
                                if full_index_update:
                                    use_index_journal = False
                                else:
                                    use_index_journal = True
                            try:
                                write_status = node_conn.write(object_id.full_oid,
                                                            object_config,
                                                            acl_journal=acl_journal,
                                                            index_journal=index_journal,
                                                            use_acl_journal=use_acl_journal,
                                                            use_index_journal=use_index_journal,
                                                            use_ldif_journal=False,
                                                            full_acl_update=full_acl_update,
                                                            full_index_update=full_index_update,
                                                            full_ldif_update=True,
                                                            full_data_update=True,
                                                            object_uuid=object_uuid,
                                                            last_used=object_last_used)
                            except MasterNodeWrite as e:
                                # The peer is the master and takes no tree
                                # object. The connection is fine, so it
                                # stays, and the node is not marked as
                                # failed either -- a failed node gets a
                                # full update of everything next time, and
                                # there is nothing wrong with what it has.
                                # The entry keeps its place in the journal
                                # and goes over once the roles are settled.
                                msg = _("Peer is master node: {node}: {object_id}")
                                msg = msg.format(node=node_name, object_id=object_id)
                                raise MasterNodeWrite(msg) from e
                            except (ConnectionTimeout, ConnectionError, ConnectionQuit) as e:
                                self.node_disconnect(node_name)
                                msg, log_msg = _("Failed to send object: {node}: {object_id}: {error}", log=True)
                                msg = msg.format(node=node_name, object_id=object_id, error=e)
                                log_msg = log_msg.format(node=node_name, object_id=object_id, error=e)
                                self.logger.warning(log_msg)
                                cluster_journal_entry.add_failed_node(node_name)
                                raise ProcessingFailed(msg) from e
                            except Exception as e:
                                self.node_disconnect(node_name)
                                cluster_journal_entry.add_failed_node(node_name)
                                enabled_nodes = self.get_enabled_nodes()
                                if node_name not in enabled_nodes:
                                    os._exit(0)
                                msg, log_msg = _("Error sending object: {node}: {object_id}: {error}", log=True)
                                msg = msg.format(node=node_name, object_id=object_id, error=e)
                                log_msg = log_msg.format(node=node_name, object_id=object_id, error=e)
                                self.logger.warning(log_msg)
                                raise ProcessingFailed(msg) from e
                            if write_status != "done":
                                cluster_journal_entry.add_failed_node(node_name)
                                continue
                            log_msg = _("Written object to node: {node}: {object_id} ({checksum})", log=True)[1]
                            log_msg = log_msg.format(node=node_name, object_id=object_id, checksum=object_checksum)
                            self.logger.debug(log_msg)
                            try:
                                index_journal_committer()
                            except ObjectDeleted:
                                pass
                            try:
                                acl_journal_committer()
                            except ObjectDeleted:
                                pass
                            try:
                                action_committer()
                            except ObjectDeleted:
                                pass
                            try:
                                cluster_journal_entry.add_node(node_name)
                            except ObjectDeleted:
                                pass
                            object_written = True
                            written_entries.append(object_id)
                    # Rename object on peer.
                    if action == "rename":
                        old_object_id = action_kwargs['old_object_id']
                        old_object_id = oid.get(old_object_id)
                        new_object_id = action_kwargs['new_object_id']
                        new_object_id = oid.get(new_object_id)
                        try:
                            rename_status = node_conn.rename(object_id=old_object_id.full_oid,
                                                            new_object_id=new_object_id.full_oid)
                        except (ConnectionTimeout, ConnectionError, ConnectionQuit) as e:
                            self.node_disconnect(node_name)
                            msg, log_msg = _("Failed to rename object: {node}: {object_id}: {error}", log=True)
                            msg = msg.format(node=node_name, object_id=object_id, error=e)
                            log_msg = log_msg.format(node=node_name, object_id=object_id, error=e)
                            self.logger.warning(log_msg)
                            raise ProcessingFailed(msg) from e
                        except Exception as e:
                            self.node_disconnect(node_name)
                            msg, log_msg = _("Failed to rename object: {node}: {object_id}: {error}", log=True)
                            msg = msg.format(node=node_name, object_id=object_id, error=e)
                            log_msg = log_msg.format(node=node_name, object_id=object_id, error=e)
                            self.logger.warning(log_msg)
                            raise ProcessingFailed(msg) from e
                        if rename_status != "done":
                            continue
                        log_msg = _("Renamed object on node: {node}: {old_id}: {new_id}", log=True)[1]
                        log_msg = log_msg.format(node=node_name, old_id=old_object_id, new_id=new_object_id)
                        self.logger.debug(log_msg)
                        try:
                            action_committer()
                        except ObjectDeleted:
                            pass
                        try:
                            cluster_journal_entry.add_node(node_name)
                        except ObjectDeleted:
                            pass
                    # Delete object on peer.
                    if action == "delete":
                        try:
                            del_status = node_conn.delete(object_id.full_oid, object_uuid)
                        except (ConnectionTimeout, ConnectionError, ConnectionQuit) as e:
                            self.node_disconnect(node_name)
                            msg, log_msg = _("Failed to delete object: {object_id}: ({node}) {error}", log=True)
                            msg = msg.format(object_id=object_id, node=node_name, error=e)
                            log_msg = log_msg.format(object_id=object_id, node=node_name, error=e)
                            self.logger.warning(log_msg)
                            raise ProcessingFailed(msg) from e
                        except Exception as e:
                            self.node_disconnect(node_name)
                            msg, log_msg = _("Error deleting object: {object_id}: ({node}) {error}", log=True)
                            msg = msg.format(object_id=object_id, node=node_name, error=e)
                            log_msg = log_msg.format(object_id=object_id, node=node_name, error=e)
                            self.logger.warning(log_msg)
                            raise ProcessingFailed(msg) from e
                        if del_status != "done":
                            continue
                        log_msg = _("Deleted object on node: {node}: {object_id}", log=True)[1]
                        log_msg = log_msg.format(node=node_name, object_id=object_id)
                        self.logger.debug(log_msg)
                        try:
                            action_committer()
                        except ObjectDeleted:
                            pass
                        try:
                            cluster_journal_entry.add_node(node_name)
                        except ObjectDeleted:
                            pass
                    # Write trash object to peer.
                    if action == "trash_write":
                        object_data = cluster_journal_entry.object_data
                        # Remove outdated cluster journal entry.
                        if not object_data:
                            try:
                                cluster_journal_entry.add_node(node_name)
                            except ObjectDeleted:
                                pass
                            if self.check_member_nodes(cluster_journal_entry):
                                self.check_online_nodes(cluster_journal_entry)
                            continue
                        trash_id = cluster_journal_entry.trash_id
                        deleted_by = cluster_journal_entry.deleted_by
                        try:
                            trash_write_status = node_conn.trash_write(trash_id=trash_id,
                                                                    object_id=object_id.full_oid,
                                                                    object_data=object_data,
                                                                    deleted_by=deleted_by)
                        except (ConnectionTimeout, ConnectionError, ConnectionQuit) as e:
                            self.node_disconnect(node_name)
                            msg, log_msg = _("Failed to send trash object: {node}: {trash_id}: {object_id}: {error}", log=True)
                            msg = msg.format(node=node_name, trash_id=trash_id, object_id=object_id, error=e)
                            log_msg = log_msg.format(node=node_name, trash_id=trash_id, object_id=object_id, error=e)
                            self.logger.warning(log_msg)
                            raise ProcessingFailed(msg) from e
                        except Exception as e:
                            self.node_disconnect(node_name)
                            msg, log_msg = _("Error sending trash object: {node}: {trash_id}: {object_id}: {error}", log=True)
                            msg = msg.format(node=node_name, trash_id=trash_id, object_id=object_id, error=e)
                            log_msg = log_msg.format(node=node_name, trash_id=trash_id, object_id=object_id, error=e)
                            self.logger.warning(log_msg)
                            raise ProcessingFailed(msg) from e
                        if trash_write_status != "done":
                            continue
                        log_msg = _("Written trash object to node: {node}: {trash_id}: {object_id}", log=True)[1]
                        log_msg = log_msg.format(node=node_name, trash_id=trash_id, object_id=object_id)
                        self.logger.debug(log_msg)
                        try:
                            action_committer()
                        except ObjectDeleted:
                            pass
                        try:
                            cluster_journal_entry.add_node(node_name)
                        except ObjectDeleted:
                            pass
                        written_entries.append(object_id)
                    # Delete trash object on peer.
                    if action == "trash_delete":
                        trash_id = cluster_journal_entry.trash_id
                        try:
                            trash_del_status = node_conn.trash_delete(trash_id)
                        except (ConnectionTimeout, ConnectionError, ConnectionQuit) as e:
                            self.node_disconnect(node_name)
                            msg, log_msg = _("Failed to delete trash object: {node}: {trash_id}: {error}", log=True)
                            msg = msg.format(node=node_name, trash_id=trash_id, error=e)
                            log_msg = log_msg.format(node=node_name, trash_id=trash_id, error=e)
                            self.logger.warning(log_msg)
                            raise ProcessingFailed(msg) from e
                        except Exception as e:
                            self.node_disconnect(node_name)
                            msg, log_msg = _("Error deleting trash object: {node}: {trash_id}: {error}", log=True)
                            msg = msg.format(node=node_name, trash_id=trash_id, error=e)
                            log_msg = log_msg.format(node=node_name, trash_id=trash_id, error=e)
                            self.logger.warning(log_msg)
                            raise ProcessingFailed(msg) from e
                        if trash_del_status != "done":
                            continue
                        log_msg = _("Deleted trash object on node: {node} ({trash_id})", log=True)[1]
                        log_msg = log_msg.format(node=node_name, trash_id=trash_id)
                        self.logger.debug(log_msg)
                        try:
                            action_committer()
                        except ObjectDeleted:
                            pass
                        try:
                            cluster_journal_entry.add_node(node_name)
                        except ObjectDeleted:
                            pass
                    # Send trash empty request to peer.
                    if action == "trash_empty":
                        trash_data = cluster_journal_entry.object_data
                        # Remove outdated cluster journal entry.
                        if not trash_data:
                            try:
                                cluster_journal_entry.add_node(node_name)
                            except ObjectDeleted:
                                pass
                            if self.check_member_nodes(cluster_journal_entry):
                                self.check_online_nodes(cluster_journal_entry)
                            continue
                        try:
                            trash_empty_status = node_conn.trash_empty(trash_data=trash_data)
                        except (ConnectionTimeout, ConnectionError, ConnectionQuit) as e:
                            self.node_disconnect(node_name)
                            msg, log_msg = _("Failed to send trash empty request: {node}: {error}", log=True)
                            msg = msg.format(node=node_name, error=e)
                            log_msg = log_msg.format(node=node_name, error=e)
                            self.logger.warning(log_msg)
                            raise ProcessingFailed(msg) from e
                        except Exception as e:
                            self.node_disconnect(node_name)
                            msg, log_msg = _("Error sending trash empty request: {node}: {error}", log=True)
                            msg = msg.format(node=node_name, error=e)
                            log_msg = log_msg.format(node=node_name, error=e)
                            self.logger.warning(log_msg)
                            raise ProcessingFailed(msg) from e
                        if trash_empty_status != "done":
                            continue
                        log_msg = _("Trash emptied on node: {node}", log=True)[1]
                        log_msg = log_msg.format(node=node_name)
                        self.logger.debug(log_msg)
                        try:
                            action_committer()
                        except ObjectDeleted:
                            pass
                        try:
                            cluster_journal_entry.add_node(node_name)
                        except ObjectDeleted:
                            pass
                # Check if object was written to member nodes.
                member_nodes_check = self.check_member_nodes(cluster_journal_entry,
                                                        timestamp=processed_timestamp,
                                                        cache=True)
                if member_nodes_check:
                    # Check if object was written to all online nodes.
                    self.check_online_nodes(cluster_journal_entry)
            except ObjectDeleted:
                pass

        return written_entries

    def process_sessions_journal(self, node_name):
        """ Process cluster sessions journal. """
        while True:
            entries_to_process = self.get_journal_entries_to_process(node_name, sessions=True)
            if not entries_to_process:
                break
            self.process_cluster_out_journal(node_name, entries_to_process)

    def process_last_used(self, node_name):
        """ Process last used updates from shared dict. """
        node_conn = self.node_conn
        if node_conn is None:
            msg = _("No node connection.")
            raise ProcessingFailed(msg)
        # Take a snapshot of entries this node hasn't synced yet.
        # synced_nodes dict tracks which nodes got which entry.
        # Key: "uuid:node_name", value: timestamp that was synced.
        pending = {}
        for object_uuid, value in multiprocessing.last_used_sync_queue.items():
            # Check if this node already synced the current value.
            synced_key = f"{object_uuid}:{node_name}"
            try:
                synced_ts = multiprocessing.last_used_synced_nodes[synced_key]
            except (KeyError, ValueError):
                synced_ts = None
            # Parse flat value "object_id|timestamp".
            parts = value.split("|", 1)
            if len(parts) != 2:
                continue
            entry_ts = parts[1]
            if synced_ts == entry_ts:
                continue
            pending[object_uuid] = value
        if not pending:
            return
        # Group by object type for batched sending.
        last_used_times = {}
        for object_uuid, value in pending.items():
            try:
                parts = value.split("|", 1)
                object_type = parts[0]
                last_used = float(parts[1])
            except Exception as e:
                log_msg = _("Broken last used entry: {uuid}: {error}", log=True)[1]
                log_msg = log_msg.format(uuid=object_uuid, error=e)
                self.logger.warning(log_msg)
                try:
                    multiprocessing.last_used_sync_queue.pop(object_uuid)
                except (KeyError, ValueError):
                    pass
                continue
            if object_type not in last_used_times:
                last_used_times[object_type] = {}
            last_used_times[object_type][object_uuid] = last_used
        # Send batched per object type.
        for object_type in last_used_times:
            last_used_objects = last_used_times[object_type]
            try:
                last_used_write_status = node_conn.last_used_write(object_type, last_used_objects)
            except (ConnectionTimeout, ConnectionError, ConnectionQuit) as e:
                self.node_disconnect(node_name)
                msg, log_msg = _("Failed to send last used times: {node}: {object_type}: {error}", log=True)
                msg = msg.format(node=node_name, object_type=object_type, error=e)
                log_msg = log_msg.format(node=node_name, object_type=object_type, error=e)
                self.logger.warning(log_msg)
                raise ProcessingFailed(msg) from e
            except Exception as e:
                self.node_disconnect(node_name)
                msg, log_msg = _("Error sending last used times: {node}: {object_type}: {error}", log=True)
                msg = msg.format(node=node_name, object_type=object_type, error=e)
                log_msg = log_msg.format(node=node_name, object_type=object_type, error=e)
                self.logger.warning(log_msg)
                raise ProcessingFailed(msg) from e
            if last_used_write_status != "done":
                continue
            log_msg = _("Sent last used times to node: {node}: {object_type}", log=True)[1]
            log_msg = log_msg.format(node=node_name, object_type=object_type)
            self.logger.debug(log_msg)
        # Mark this node as synced. Remove entry once all online
        # nodes have received it.
        online_nodes = list(multiprocessing.online_nodes)
        # Read once, not per entry: the node list does not change while
        # we walk the batch, and this runs on every last used write --
        # one login, one query, for a list that is the same every time.
        all_nodes = self.get_all_node_names()
        for object_uuid, value in pending.items():
            entry_ts = value.split("|", 1)[1]
            # Check if value was updated since our snapshot.
            try:
                current = multiprocessing.last_used_sync_queue[object_uuid]
            except (KeyError, ValueError):
                continue
            current_ts = current.split("|", 1)[1]
            if current_ts != entry_ts:
                continue
            # Mark this node as synced for this timestamp.
            synced_key = f"{object_uuid}:{node_name}"
            multiprocessing.last_used_synced_nodes[synced_key] = entry_ts
            # Check if all online nodes have synced this entry.
            all_synced = True
            for n in online_nodes:
                check_key = f"{object_uuid}:{n}"
                try:
                    n_ts = multiprocessing.last_used_synced_nodes[check_key]
                except (KeyError, ValueError):
                    all_synced = False
                    break
                if n_ts != entry_ts:
                    all_synced = False
                    break
            if all_synced:
                try:
                    multiprocessing.last_used_sync_queue.pop(object_uuid)
                except (KeyError, ValueError):
                    pass
                # Clean up synced_nodes entries. Over all nodes, not
                # just the online ones: a node that was marked and then
                # went offline drops out of online_nodes, and its mark
                # would stay behind forever.
                for n in all_nodes:
                    try:
                        multiprocessing.last_used_synced_nodes.pop(f"{object_uuid}:{n}")
                    except (KeyError, ValueError):
                        pass

    def get_all_node_names(self):
        """ Every node of our site, online or not. """
        return backend.search(object_type="node",
                            attribute="uuid",
                            value="*",
                            realm=config.realm,
                            site=config.site,
                            return_type="name")

    def drop_state_entry(self, state_id, entry_ts, all_nodes, notify=True):
        """ Take a state out of the sync queue and let its writer go.

        Whoever queued a state is blocked on the cluster event until
        every node has confirmed it (see cluster_sync_state()), so the
        event has to be set on every way out of the queue -- not only
        the successful one. A state that is gone would otherwise hold
        that caller for its full timeout, on the login path.

        ``notify`` is off for a delete: nobody waits for one, and
        opening a POSIX semaphore only to unlink it again would be
        syscalls spent on an audience that does not exist.
        """
        if notify:
            object_event = multiprocessing.Event(f"/cluster_journal_{entry_ts}")
            object_event.set()
            object_event.unlink()
        try:
            multiprocessing.states_sync_queue.pop(state_id)
        except (KeyError, ValueError):
            pass
        for n in all_nodes:
            try:
                multiprocessing.states_sync_synced_nodes.pop(f"{state_id}:{n}")
            except (KeyError, ValueError):
                pass
        try:
            multiprocessing.states_sync_synced_nodes.pop(f"{state_id}:{STATE_RELEASED_MARKER}")
        except (KeyError, ValueError):
            pass

    def _state_synced_to(self, state_id, entry_ts, nodes):
        """ Do all of <nodes> have this version of the state? """
        for n in nodes:
            try:
                n_ts = multiprocessing.states_sync_synced_nodes[f"{state_id}:{n}"]
            except (KeyError, ValueError):
                return False
            if n_ts != entry_ts:
                return False
        return True

    def release_state_writer(self, state_id, entry_ts):
        """ Let the caller waiting in cluster_sync_state() go on.

        Once per version of the state, which the marker remembers --
        every node's states process gets here for the same entry. Set
        but not unlinked, like check_member_nodes() does it: the entry
        stays queued until the online nodes have it too, and
        drop_state_entry() unlinks the event when it goes. """
        marker_key = f"{state_id}:{STATE_RELEASED_MARKER}"
        try:
            released_ts = multiprocessing.states_sync_synced_nodes[marker_key]
        except (KeyError, ValueError):
            released_ts = None
        if released_ts == entry_ts:
            return
        object_event = multiprocessing.Event(f"/cluster_journal_{entry_ts}")
        object_event.set()
        object_event.close()
        multiprocessing.states_sync_synced_nodes[marker_key] = entry_ts

    def process_states(self, node_name):
        """ Process states from shared dict. """
        node_conn = self.node_conn
        if node_conn is None:
            msg = _("No node connection.")
            raise ProcessingFailed(msg)
        # Take a snapshot of entries this node hasn't synced yet.
        # synced_nodes dict tracks which nodes got which entry.
        # Key: "uuid:node_name", value: timestamp that was synced.
        pending = {}
        for state_id, value in multiprocessing.states_sync_queue.items():
            # Check if this node already synced the current value.
            synced_key = f"{state_id}:{node_name}"
            try:
                synced_ts = multiprocessing.states_sync_synced_nodes[synced_key]
            except (KeyError, ValueError):
                synced_ts = None
            # Parse flat value "action|expiry|timestamp".
            parts = value.split("|", 2)
            if len(parts) != 3:
                continue
            entry_ts = parts[2]
            if synced_ts == entry_ts:
                continue
            pending[state_id] = value
        if not pending:
            return
        all_nodes = self.get_all_node_names()
        # Send pending states. Only what a node confirmed is marked as
        # synced below -- everything else stays queued and is retried.
        sent = {}
        for state_id in pending:
            value = pending[state_id]
            action, expiry, entry_ts = value.split("|", 2)
            notify = action != "delete"
            shared_dict_name = state_id.split(":")[0]
            shared_dict = None
            if shared_dict_name in SUPPORTED_STATE_DICTS:
                shared_dict = getattr(multiprocessing, shared_dict_name, None)
            if shared_dict is None:
                # Nothing a retry can fix, so drop it rather than let
                # it wedge this node's states sync forever: raising
                # here would abort the batch, leave the entry queued,
                # and hit the very same entry on the next round.
                msg = _("Unusable state ID, dropping: {node}: {state_id}", log=True)[1]
                msg = msg.format(node=node_name, state_id=state_id)
                self.logger.warning(msg)
                self.drop_state_entry(state_id, entry_ts, all_nodes, notify=notify)
                continue
            state_data = None
            if action != "delete":
                # An int on the wire: it ends up as the expire argument
                # of the peer's shared dict, and a string only survives
                # that by accident.
                expiry = int(float(expiry))
                try:
                    state_data = shared_dict[state_id]
                except Exception:
                    # Not an error: states are short lived. This one
                    # was consumed or expired between being queued and
                    # us getting to it, so there is nothing left to
                    # send and nothing left to wait for either.
                    log_msg = _("State gone before it was synced: {node}: {state_id}", log=True)[1]
                    log_msg = log_msg.format(node=node_name, state_id=state_id)
                    self.logger.debug(log_msg)
                    self.drop_state_entry(state_id, entry_ts, all_nodes)
                    continue
            try:
                if action == "delete":
                    state_status = node_conn.del_state(shared_dict_name, state_id)
                else:
                    state_status = node_conn.set_state(shared_dict_name,
                                                    state_id, state_data,
                                                    expiry)
            except (ConnectionTimeout, ConnectionError, ConnectionQuit) as e:
                self.node_disconnect(node_name)
                msg, log_msg = _("Failed to send state: {node}: {state_id}: {error}", log=True)
                msg = msg.format(node=node_name, state_id=state_id, error=e)
                log_msg = log_msg.format(node=node_name, state_id=state_id, error=e)
                self.logger.warning(log_msg)
                raise ProcessingFailed(msg) from e
            except Exception as e:
                self.node_disconnect(node_name)
                msg, log_msg = _("Error sending state: {node}: {state_id}: {error}", log=True)
                msg = msg.format(node=node_name, state_id=state_id, error=e)
                log_msg = log_msg.format(node=node_name, state_id=state_id, error=e)
                self.logger.warning(log_msg)
                raise ProcessingFailed(msg) from e
            if state_status != "done":
                # The peer refused it. Leaving it out of <sent> is the
                # whole point: marking it synced would release the
                # writer and let a login complete on a node that does
                # not have the state -- or, for a delete, let the state
                # stay collectable there.
                log_msg = _("Node refused state: {node}: {action}: {state_id}: {status}", log=True)[1]
                log_msg = log_msg.format(node=node_name, action=action,
                                        state_id=state_id, status=state_status)
                self.logger.warning(log_msg)
                continue
            sent[state_id] = value
            log_msg = _("Sent state to node: {node}: {action}: {state_id}", log=True)[1]
            log_msg = log_msg.format(node=node_name, action=action,
                                    state_id=state_id)
            self.logger.debug(log_msg)
        # Mark this node as synced. Then the same two steps the object
        # journal takes (check_member_nodes/check_online_nodes): the
        # writer waiting in cluster_sync_state() is let go once every
        # member node has the state, and the entry is only dropped once
        # every online node has it -- a node that is online but not a
        # member yet is still catching up, and has to get it as well.
        #
        # Without the min_written_nodes shortcut check_member_nodes()
        # has: it would let the login go on before a member has the
        # state, which is what waiting for them is there to prevent.
        member_nodes = [n for n in multiprocessing.member_nodes
                        if n != self.host_name]
        online_nodes = [n for n in multiprocessing.online_nodes
                        if n != self.host_name]
        for state_id, value in sent.items():
            action, _expiry, entry_ts = value.split("|", 2)
            # Check if value was updated since our snapshot.
            try:
                current = multiprocessing.states_sync_queue[state_id]
            except (KeyError, ValueError):
                continue
            current_ts = current.split("|", 2)[2]
            if current_ts != entry_ts:
                continue
            # Mark this node as synced for this timestamp.
            synced_key = f"{state_id}:{node_name}"
            multiprocessing.states_sync_synced_nodes[synced_key] = entry_ts
            if not self._state_synced_to(state_id, entry_ts, member_nodes):
                continue
            # Nobody waits for a delete.
            notify = action != "delete"
            if notify:
                self.release_state_writer(state_id, entry_ts)
            if not self._state_synced_to(state_id, entry_ts, online_nodes):
                continue
            # Everyone has it: clear the entry. Same way out as a state
            # that turned out to be gone, so both go through one place.
            self.drop_state_entry(state_id, entry_ts, all_nodes,
                                notify=notify)

    def set_node_sync(self, node_name, sync_time):
        try:
            self.node_conn.set_node_sync(sync_time)
        except (ConnectionTimeout, ConnectionError, ConnectionQuit) as e:
            self.node_disconnect(node_name)
            log_msg = _("Failed to set cluster sync state: {node}: {error}", log=True)[1]
            log_msg = log_msg.format(node=node_name, error=e)
            self.logger.warning(log_msg)
            raise
        except Exception as e:
            self.node_disconnect(node_name)
            log_msg = _("Error setting cluster sync state: {node}: {error}", log=True)[1]
            log_msg = log_msg.format(node=node_name, error=e)
            self.logger.warning(log_msg)
            raise

    def unset_node_sync(self, node_name):
        try:
            self.node_conn.unset_node_sync()
        except (ConnectionTimeout, ConnectionError, ConnectionQuit) as e:
            self.node_disconnect(node_name)
            log_msg = _("Failed to unset cluster sync state: {node}: {error}", log=True)[1]
            log_msg = log_msg.format(node=node_name, error=e)
            self.logger.warning(log_msg)
            raise
        except Exception as e:
            self.node_disconnect(node_name)
            log_msg = _("Error unsetting cluster sync state: {node}: {error}", log=True)[1]
            log_msg = log_msg.format(node=node_name, error=e)
            self.logger.warning(log_msg)
            raise

    def check_online_nodes(self, cluster_journal_entry):
        org_timestamp = cluster_journal_entry.timestamp
        try:
            cluster_journal_entry.lock(write=True)
        except ObjectDeleted:
            return
        try:
            entry_nodes = cluster_journal_entry.get_nodes()
            online_nodes = sorted(multiprocessing.online_nodes)
            online_nodes_in_sync = True
            for node_name in online_nodes:
                if node_name in entry_nodes:
                    continue
                online_nodes_in_sync = False
            if not online_nodes_in_sync:
                return
            # Delete journal entries must be synced to all enabled nodes
            # even offline ones.
            all_nodes_in_sync = True
            actions = cluster_journal_entry.get_actions()
            if "delete" in actions \
            or "trash_delete" in actions:
                enabled_nodes = list(self.get_enabled_nodes())
                for node_name in enabled_nodes:
                    if node_name == self.host_name:
                        continue
                    if node_name in entry_nodes:
                        continue
                    all_nodes_in_sync = False
            if not all_nodes_in_sync:
                return
            events = cluster_journal_entry.get_object_events()
            for object_event in events:
                object_event.set()
                object_event.unlink()
            if org_timestamp != cluster_journal_entry.timestamp:
                return
            try:
                cluster_journal_entry.delete()
            except ObjectDeleted:
                pass
            try:
                self.processed_journal_entries.pop(cluster_journal_entry.journal_id)
            except KeyError:
                pass
        finally:
            cluster_journal_entry.release()

    def check_member_nodes(self, cluster_journal_entry, timestamp=None, cache=False):
        if timestamp is None:
            timestamp = cluster_journal_entry.timestamp
        try:
            cluster_journal_entry.lock(write=True)
        except ObjectDeleted:
            return True
        try:
            entry_nodes = sorted(cluster_journal_entry.get_nodes())
            member_nodes = sorted(multiprocessing.member_nodes)
            written_nodes = 0
            member_nodes_in_sync = True
            for node_name in member_nodes:
                if node_name in entry_nodes:
                    written_nodes += 1
                    continue
                member_nodes_in_sync = False
            if config.two_node_setup:
                self.min_written_nodes = 0
            elif self.min_written_nodes is True:
                self.min_written_nodes = len(member_nodes)
            if written_nodes >= self.min_written_nodes:
                member_nodes_in_sync = True
            if not member_nodes_in_sync:
                return False
            events = cluster_journal_entry.get_object_events()
            for object_event in events:
                object_event.set()
                #object_event.unlink()
            if timestamp != cluster_journal_entry.timestamp:
                return False
            if cache:
                self.processed_journal_entries[cluster_journal_entry.journal_id] = timestamp
        finally:
            cluster_journal_entry.release()
        return True

    def handle_nsscache_sync(self, node_name):
        # Handle nsscache sync requests.
        for sync_time in multiprocessing.nsscache_sync_queue:
            if node_name not in multiprocessing.member_nodes:
                continue
            sync_sent_to_all_nodes = True
            for x_node in multiprocessing.member_nodes:
                multiprocessing.nsscache_sync_queue.lock()
                try:
                    node_list = multiprocessing.nsscache_sync_queue[sync_time]
                except KeyError:
                    continue
                finally:
                    multiprocessing.nsscache_sync_queue.release()
                if x_node in node_list:
                    continue
                sync_sent_to_all_nodes = False
                break
            if sync_sent_to_all_nodes:
                multiprocessing.nsscache_sync_queue.lock()
                try:
                    multiprocessing.nsscache_sync_queue.pop(sync_time)
                except KeyError:
                    pass
                finally:
                    multiprocessing.nsscache_sync_queue.release()
                return
            try:
                node_list = multiprocessing.nsscache_sync_queue[sync_time]
            except KeyError:
                continue
            if node_name in node_list:
                continue
            multiprocessing.nsscache_sync_queue.lock()
            try:
                # Send sync request.
                try:
                    self.node_conn.do_nsscache_sync()
                except Exception as e:
                    self.node_disconnect(node_name)
                    log_msg = _("Failed to send nsscache sync request: {node}: {error}", log=True)[1]
                    log_msg = log_msg.format(node=node_name, error=e)
                    self.logger.warning(log_msg)
                    continue
                else:
                    try:
                        node_list = multiprocessing.nsscache_sync_queue[sync_time]
                    except KeyError:
                        continue
                    node_list.append(node_name)
                    try:
                        multiprocessing.nsscache_sync_queue[sync_time] = node_list
                    except KeyError:
                        pass
                    log_msg = _("nsscache sync request sent to node: {node}", log=True)[1]
                    log_msg = log_msg.format(node=node_name)
                    self.logger.info(log_msg)
            finally:
                multiprocessing.nsscache_sync_queue.release()

    def handle_radius_reload(self, node_name):
        # Handle radius reload requests.
        for reload_time in multiprocessing.radius_reload_queue:
            if node_name not in multiprocessing.member_nodes:
                continue
            all_nodes_reloaded = True
            for x_node in multiprocessing.member_nodes:
                multiprocessing.radius_reload_queue.lock()
                try:
                    node_list = multiprocessing.radius_reload_queue[reload_time]
                except KeyError:
                    continue
                finally:
                    multiprocessing.radius_reload_queue.release()
                if x_node in node_list:
                    continue
                all_nodes_reloaded = False
                break
            if all_nodes_reloaded:
                multiprocessing.radius_reload_queue.lock()
                try:
                    multiprocessing.radius_reload_queue.pop(reload_time)
                except KeyError:
                    pass
                finally:
                    multiprocessing.radius_reload_queue.release()
                return
            try:
                node_list = multiprocessing.radius_reload_queue[reload_time]
            except KeyError:
                continue
            if node_name in node_list:
                continue
            # Make sure radius gets reloaded (after objects have changed.).
            multiprocessing.radius_reload_queue.lock()
            try:
                self.node_conn.do_radius_reload()
            except Exception as e:
                self.node_disconnect(node_name)
                log_msg = _("Failed to send radius reload request: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                break
            else:
                try:
                    node_list = multiprocessing.radius_reload_queue[reload_time]
                except KeyError:
                    continue
                node_list.append(node_name)
                try:
                    multiprocessing.radius_reload_queue[reload_time] = node_list
                except KeyError:
                    pass
                log_msg = _("Radius reload request sent to node: {node}", log=True)[1]
                log_msg = log_msg.format(node=node_name)
                self.logger.info(log_msg)
            finally:
                multiprocessing.radius_reload_queue.release()

    def handle_daemon_reload(self, node_name):
        # Handle daemon reload requests.
        for reload_time in multiprocessing.daemon_reload_queue:
            if node_name not in multiprocessing.member_nodes:
                continue
            all_nodes_reloaded = True
            for x_node in multiprocessing.member_nodes:
                multiprocessing.daemon_reload_queue.lock()
                try:
                    node_list = multiprocessing.daemon_reload_queue[reload_time]
                except KeyError:
                    continue
                finally:
                    multiprocessing.daemon_reload_queue.release()
                if x_node in node_list:
                    continue
                all_nodes_reloaded = False
                break
            if all_nodes_reloaded:
                multiprocessing.daemon_reload_queue.lock()
                try:
                    multiprocessing.daemon_reload_queue.pop(reload_time)
                except KeyError:
                    pass
                finally:
                    multiprocessing.daemon_reload_queue.release()
                # Reload ourselves.
                try:
                    self.comm_handler.send("controld", command="reload")
                except Exception as e:
                    log_msg = _("Failed to send reload command to controld: {error}", log=True)[1]
                    log_msg = log_msg.format(error=e)
                    self.logger.critical(log_msg)
                return
            try:
                node_list = multiprocessing.daemon_reload_queue[reload_time]
            except KeyError:
                continue
            if node_name in node_list:
                continue
            multiprocessing.daemon_reload_queue.lock()
            try:
                self.node_conn.do_daemon_reload()
            except Exception as e:
                self.node_disconnect(node_name)
                log_msg = _("Failed to send daemon reload request: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                break
            else:
                try:
                    node_list = multiprocessing.daemon_reload_queue[reload_time]
                except KeyError:
                    continue
                node_list.append(node_name)
                try:
                    multiprocessing.daemon_reload_queue[reload_time] = node_list
                except KeyError:
                    pass
                log_msg = _("Daemon reload request sent to node: {nodes}", log=True)[1]
                log_msg = log_msg.format(nodes=node_list)
                self.logger.info(log_msg)
            finally:
                multiprocessing.daemon_reload_queue.release()

    def send_daemon_command_logged(self, daemon, command):
        """ Ask controld to start or stop a daemon, and log a failure
        instead of raising it: see switch_master_node(). """
        try:
            send_daemon_command(daemon=daemon, command=command)
        except Exception as e:
            log_msg = _("Failed to send '{command}' for {daemon} to otpme-controld: {error}", log=True)[1]
            log_msg = log_msg.format(command=command, daemon=daemon, error=e)
            self.logger.critical(log_msg)
            return False
        return True

    def start_idled(self):
        send_daemon_command(daemon="idled", command="start")

    def stop_idled(self):
        send_daemon_command(daemon="idled", command="stop")

    def start_racd(self):
        send_daemon_command(daemon="racd", command="start")

    def stop_racd(self):
        send_daemon_command(daemon="racd", command="stop")

    def start_ldapd(self):
        send_daemon_command(daemon="ldapd", command="start")

    def stop_ldapd(self):
        send_daemon_command(daemon="ldapd", command="stop")

    def reload_haproxy(self):
        """ Tell controld that the member nodes changed.

        controld runs the load balancer, because it holds the floating
        IP it listens on and has the privileges for its port. It does
        nothing when it is not the master.
        """
        if not config.start_haproxy:
            return
        try:
            self.comm_handler.send("controld", command="reload_haproxy")
        except Exception as e:
            log_msg = _("Failed to send haproxy reload: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)

    def start_freeradius(self):
        """ Have controld start FreeRADIUS.

        We run as the OTPme user, FreeRADIUS has to be started as root
        to change to FREERADIUS_USER. Asked only while it is not running:
        this is called on every round of the quorum check.
        """
        from otpme.lib.freeradius.utils import status
        try:
            status()
        except Exception:
            pass
        else:
            return
        try:
            self.comm_handler.send("controld", command="start_freeradius")
        except Exception as e:
            log_msg = _("Failed to start freeradius: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

    def stop_freeradius(self):
        """ Have controld stop FreeRADIUS: it may run as another user. """
        from otpme.lib.freeradius.utils import status
        try:
            status()
        except Exception:
            return
        try:
            self.comm_handler.send("controld", command="stop_freeradius")
        except Exception as e:
            log_msg = _("Failed to stop freeradius: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

    def close_node_check_connection(self, node_name):
        """ Close all node check connections. """
        proc = self.node_check_connections[node_name]
        proc.terminate()
        proc.join()
        try:
            self.node_check_connections.pop(node_name)
        except KeyError:
            pass

    def close_node_check_connections(self):
        """ Close all node check connections. """
        for node_name in list(self.node_check_connections):
            self.close_node_check_connection(node_name)

    def close_node_write_connection(self, node_name):
        """ Close all node write connections. """
        proc = self.node_write_connections[node_name]
        proc.terminate()
        proc.join()
        try:
            self.node_write_connections.pop(node_name)
        except KeyError:
            pass

    def close_node_write_connections(self):
        """ Close all node write connections. """
        for node_name in list(self.node_write_connections):
            self.close_node_write_connection(node_name)

    def close_node_sessions_connection(self, node_name):
        """ Close node sessions connection. """
        proc = self.node_sessions_connections[node_name]
        proc.terminate()
        proc.join()
        try:
            self.node_sessions_connections.pop(node_name)
        except KeyError:
            pass

    def close_node_sessions_connections(self):
        """ Close all node sessions connections. """
        for node_name in list(self.node_sessions_connections):
            self.close_node_sessions_connection(node_name)

    def close_node_last_used_connection(self, node_name):
        """ Close node last used connection. """
        proc = self.node_last_used_connections[node_name]
        proc.terminate()
        proc.join()
        try:
            self.node_last_used_connections.pop(node_name)
        except KeyError:
            pass

    def close_node_last_used_connections(self):
        """ Close all node last used connections. """
        for node_name in list(self.node_last_used_connections):
            self.close_node_last_used_connection(node_name)

    def close_node_states_sync_connection(self, node_name):
        """ Close node states sync connection. """
        proc = self.node_states_sync_connections[node_name]
        proc.terminate()
        proc.join()
        try:
            self.node_states_sync_connections.pop(node_name)
        except KeyError:
            pass

    def close_node_states_sync_connections(self):
        """ Close all node states sync connections. """
        for node_name in list(self.node_states_sync_connections):
            self.close_node_states_sync_connection(node_name)

    def _run(self, reload=False, master_node=False, **kwargs):
        """ Start daemon loop. """
        # Setup logger.
        self.logger = log.setup_logger(pid=True)
        # Set max client connections.
        self.max_conn = self.get_max_conn("clusterd_max_conn")
        # Set signal handler.
        signal.signal(signal.SIGTERM, self.signal_handler)
        signal.signal(signal.SIGINT, self.signal_handler)
        # Set node vote to (1 - daemon start time) (e.g.first started
        # node gets master node if all nodes have the same data
        # revision.
        config.node_vote = 1 - time.time()
        # Initially we dont have quorum.
        config.cluster_quorum = False
        multiprocessing.cluster_quorum.clear()
        # On daemon reload we have to keep master node status.
        if reload:
            if master_node:
                sync_time = time.time()
                config.touch_node_sync_file(sync_time)
            else:
                config.remove_node_sync_file()
        else:
            config.remove_node_sync_file()
            # A start and not a reload, so this node has not synced with the
            # master yet and its vote has to say so. On a reload the time
            # file stays: the node is the same one it was a moment ago and
            # has no business looking freshly booted.
            config.remove_node_sync_time_file()
        # Configure ourselves (e.g. certificates etc.).
        try:
            self.configure()
        except Exception as e:
            log_msg = _("Failed to configure {name}", log=True)[1]
            log_msg = log_msg.format(name=self.name)
            self.logger.critical(log_msg)
        # All protocols we support.
        self.protocols = config.get_otpme_protocols(self.name, server=True)
        # Set socket banner.
        self.socket_banner = f"{status_codes.OK} {self.full_name} {config.my_version}"

        # Add default connection handler.
        try:
            self.set_connection_handler()
        except Exception as e:
            log_msg = _("Failed to set connection handler: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        # Setup sockets.
        self.setup_sockets()

        # We can drop privileges AFTER sockets are created. This is needed when
        # listening to well known ports (<1024), which requires root privileges.
        try:
            self.drop_privileges()
        except Exception as e:
            log_msg = _("Failed to drop privileges: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        # Make sure cluster in-journal is clean on daemon start.
        self.clean_cluster_in_journal()

        # Set node setup.
        self.set_node_setup()

        # Start listening on sockets.
        for s in self.sockets:
            try:
                s.listen()
            except Exception as e:
                log_msg = _("Unable to listen on socket: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)

        # Notify controld that we are ready.
        try:
            self.comm_handler.send("controld", command="ready")
        except Exception as e:
            log_msg = _("Failed to send ready message to controld: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        log_msg = _("{name} started", log=True)[1]
        log_msg = log_msg.format(name=self.full_name)
        self.logger.info(log_msg)

        # Wait for first keepalive packet that indicates all
        # daemons (e.g. syncd) are ready.
        try:
            sender, command, data = self.comm_handler.recv(sender="controld")
        except ExitOnSignal:
            return
        except Exception as e:
            log_msg = _("Failed to receive daemon message: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
            return
        if command != "ping":
            msg = _("Received wrong command: {command}")
            msg = msg.format(command=command)
            raise OTPmeException(msg)
        # Response keepalive packet.
        self.comm_handler.send("controld", "pong")

        if self.node_disabled:
            log_msg = _("Not starting cluster processes: Node disabled", log=True)[1]
            self.logger.warning(log_msg)

        self.nsscache_sync.init()

        first_run = True
        daemon_command = None
        while True:
            if config.daemon_shutdown:
                # Run socket cleanup so the listen child processes see
                # self.shutdown=True (shared bool) and exit their accept
                # loop. Without this they outlive the parent as orphans.
                try:
                    self.close()
                except Exception as e:
                    log_msg = _("Error during shutdown close: {error}", log=True)[1]
                    log_msg = log_msg.format(error=e)
                    self.logger.warning(log_msg)
                os._exit(0)

            if first_run:
                self.handle_childs(reload=reload)
                first_run = False
            else:
                self.node_disabled_check()

            try:
                # Try to read daemon message.
                try:
                    sender, \
                    daemon_command, \
                    data = self.comm_handler.recv()
                except ExitOnSignal:
                    break
                except TimeoutReached:
                    daemon_command = None
                except Exception as e:
                    msg, log_msg = _("Error receiving daemon message: {error}", log=True)
                    msg = msg.format(error=e)
                    log_msg = log_msg.format(error=e)
                    self.logger.critical(log_msg, exc_info=True)
                    raise OTPmeException(msg) from e

                if daemon_command is None:
                    continue
                try:
                    self._handle_daemon_command(sender, daemon_command, data)
                except UnknownCommand:
                    pass
                except DaemonQuit:
                    break
                except DaemonReload:
                    # FIXME: Get reload command via network to reload on changes of own host?
                    # Check for config changes.
                    restart = self.configure()
                    if restart:
                        break
                    # Inform controld that we finished our reload.
                    self.comm_handler.send("controld", command="reload_done")
                if daemon_command == "ip_configured":
                    config.master_failover = False
                if daemon_command == "ip_deconfigured":
                    config.master_failover = False
                if daemon_command == "handle_childs":
                    self.handle_childs(reload=reload)
            except (KeyboardInterrupt, SystemExit):
                pass
            except Exception as e:
                msg, log_msg = _("Unhandled error in clusterd: {error}", log=True)
                msg = msg.format(error=e)
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg, exc_info=True)
                #config.raise_exception()

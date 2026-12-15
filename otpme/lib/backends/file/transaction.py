# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time
import shutil
import functools
import threading
#from functools import wraps
try:
    import simdjson as json
except Exception:
    try:
        import ujson as json
    except Exception:
        import json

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
from otpme.lib import nsscache
from otpme.lib import filetools
from otpme.lib import sign_key_cache
from otpme.lib import multiprocessing
# No clusterd import here: clusterd imports the backend, which imports
# this module, so whichever of the two is loaded first would find the
# other one half built. Importing clusterd first raised ImportError on
# exactly this line. The three handle_cluster_* methods below import
# cluster_sync_object at call time instead, when both sides are up --
# the same way backends/file/file.py does it for last_used_write.

from otpme.lib.exceptions import *

#thread_locks = {}
current_job_transactions = {}
#session_lock = threading.Lock()
default_callback = config.get_callback()

logger = config.logger
#DB_LOCK_TYPE = "db_session"
F_TRANSACTION_LOCK_TYPE = "transaction.file"
I_TRANSACTION_LOCK_TYPE = "transaction.index"
O_TRANSACTION_LOCK_TYPE = "transaction.object"

DEBUG_SLOT = "transactions"
FILE_TRANSACTIONS_DIR = os.path.join(config.transaction_dir, "files")
OBJECT_TRANSACTIONS_DIR = os.path.join(config.transaction_dir, "objects")

# Make sure transaction directories exists.
transaction_dirs = [
                FILE_TRANSACTIONS_DIR,
                OBJECT_TRANSACTIONS_DIR,
                ]

#locking.register_lock_type(DB_LOCK_TYPE, module=__file__)
locking.register_lock_type(F_TRANSACTION_LOCK_TYPE, module=__file__)
locking.register_lock_type(I_TRANSACTION_LOCK_TYPE, module=__file__)
locking.register_lock_type(O_TRANSACTION_LOCK_TYPE, module=__file__)

def init():
    """ Init transaction dirs. """
    for x in transaction_dirs:
        if os.path.exists(x):
            continue
        filetools.create_dir(path=x,
                            user=config.user,
                            group=config.group,
                            mode=0o770)
def atfork():
    global session_lock
    global current_job_transactions
    session_lock = threading.Lock()
    current_job_transactions.clear()

def cleanup():
    """ Cleanup transactions. """
    _transaction = get_transaction(active=False)
    if not _transaction:
        return
    _transaction._remove_incomplete_transaction(quiet=True)

def get_overlay_file(object_id, active=True):
    """ Build object overlay file path. """
    filename = oid.oid_to_fs_name(object_id.read_oid)
    filename = f"{filename}.json"
    overlay_file = os.path.join(OVERLAY_DIR, filename)
    if not active:
        return overlay_file
    if not os.path.exists(overlay_file):
        return
    return overlay_file

def handle_transaction(func):
    """ Decorator to handle transactions within the file backend. """
    def wrapper(*args, **kwargs):
        close_session = True
        try:
            no_transaction = kwargs.pop('no_transaction')
        except Exception:
            no_transaction = False
        # Get transactions, even not actives anymore to use the session
        # e.g. for reading from sqlite transaction.
        use_transaction = False
        _transaction = get_transaction(active=None)
        # Transaction ID added to kwargs to get good function cache results.
        # Thats needed because results differ with an active transaction. This
        # is needed especially for shared caches.
        transaction_id = None
        if _transaction:
            transaction_id = _transaction.id
            # If we got a transaction use it.
            use_transaction = True
        # But not if we got no_transaction from kwargs.
        if no_transaction:
            use_transaction = False
            # When doing stuff without transaction but with a active transaction
            # we must keep the session open to keep any DB transaction.
            if _transaction:
                close_session = False
        # Use transaction session.
        if use_transaction:
            close_session = False
            session = _transaction.session
        else:
            # Use pre-opened session if exists.
            if config.session:
                close_session = False
                session = config.session
            else:
                _index = config.get_index_module()
                session = _index.get_db_connection()
        # Run function.
        try:
            result = func(*args, session=session,
                        transaction_id=transaction_id,
                        **kwargs)
        except Exception:
            session.rollback()
            session.close()
            raise
        finally:
            if close_session:
                session.close()
        return result

    # Update func/method.
    functools.update_wrapper(wrapper, func)
    if not hasattr(wrapper, '__wrapped__'):
        # Python 2.7
        wrapper.__wrapped__ = func

    return wrapper

def get_transaction(active=True):
    """ Get transaction. """
    global current_job_transactions
    proc_id = multiprocessing.get_id()
    try:
        transaction = current_job_transactions[proc_id]
        if active is not None:
            if transaction.active != active:
                return
    except Exception as e:
        transaction = None
    return transaction

def add_transaction(transaction):
    """ Add transaction. """
    global current_job_transactions
    proc_id = multiprocessing.get_id()
    current_job_transactions[proc_id] = transaction

def remove_transaction():
    """ Remove transaction. """
    global current_job_transactions
    proc_id = multiprocessing.get_id()
    current_job_transactions.pop(proc_id)

def get_file_transactions():
    """ Get all file transaction IDs. """
    file_transactions = filetools.list_dir(FILE_TRANSACTIONS_DIR)
    return file_transactions

def get_object_transactions():
    """ Get all object transaction UUIDs. """
    object_transactions = filetools.list_dir(OBJECT_TRANSACTIONS_DIR)
    return object_transactions

def get_transaction_start(spool_dir, transaction_id):
    """ When a transaction began: the time its id starts with.

    Not the ctime of its directory, which these were sorted by. That is
    the time of whatever changed in the directory last -- a status
    written, an entry removed -- is coarse enough on ext4 for two to be
    the same, and is the same for all of them after a restore. The ctime
    is only asked where the id does not start with a time.
    """
    try:
        return float(transaction_id.split(":")[0])
    except ValueError:
        try:
            return os.path.getctime(os.path.join(spool_dir, transaction_id))
        except OSError:
            return 0.0

def get_transaction_objects(_transaction):
    """ The read OIDs of the objects a transaction that was read changes.

    From its journal and cluster journal. The entries name an object as
    full OID or as read OID, depending on the action, and a rename names
    two.
    """
    read_oids = set()
    entries = list(_transaction.journal_entries.values())
    entries += list(_transaction.cluster_journal_entries.values())
    for entry in entries:
        for key in ("object_id", "new_object_id", "old_oid", "new_oid"):
            try:
                x_oid = entry[key]
            except (KeyError, TypeError):
                continue
            try:
                read_oids.add(oid.get(object_id=x_oid).read_oid)
            except Exception:
                continue
    return read_oids

def get_pending_transactions():
    """ File and object transactions on disk, as one list, oldest first.

    One list and not one kind after the other: an object transaction
    that began before a file transaction is replayed before it. Each
    entry is (start time, transaction class, id).
    """
    pending = []
    for x in get_file_transactions():
        x_start = get_transaction_start(FILE_TRANSACTIONS_DIR, x)
        pending.append((x_start, FileTransaction, x))
    for x in get_object_transactions():
        x_start = get_transaction_start(OBJECT_TRANSACTIONS_DIR, x)
        pending.append((x_start, ObjectTransaction, x))
    pending.sort(key=lambda x: x[0])
    return pending

def begin_transaction(name=None, callback=default_callback):
    """ Begin transaction. """
    _transaction = get_transaction(active=None)
    if _transaction:
        msg = _("Running transaction exists: {name}")
        msg = msg.format(name=_transaction.name)
        raise AlreadyExists(msg)
    proc_id = multiprocessing.get_id()
    if proc_id is None:
        msg = _("Transaction failed: Unable to get process/thread name.")
        raise OTPmeException(msg)
    if name is not None:
        proc_id = f"{proc_id}:{name}"
    # Get object transaction.
    _transaction = ObjectTransaction(name=proc_id, callback=callback)
    # Mark transaction as active.
    _transaction.active = True
    if config.debug_level(DEBUG_SLOT) > 0:
        log_msg = _("Begin transaction: {id}", log=True)[1]
        log_msg = log_msg.format(id=_transaction.id)
        logger.debug(log_msg)
    # Start transaction.
    _transaction.begin()
    add_transaction(_transaction)
    if config.debug_level(DEBUG_SLOT) > 0:
        log_msg = _("Transaction started: {id}", log=True)[1]
        log_msg = log_msg.format(id=_transaction.id)
        logger.debug(log_msg)
    return _transaction

def end_transaction(write=True):
    """ End transaction. """
    # Remove transaction from list.
    _transaction = get_transaction(active=None)
    if not _transaction:
        log_msg = _("Uhhh, tried to end not existing transaction.", log=True)[1]
        logger.warning(log_msg)
        return

    try:
        # Make sure cached objects are written to this transaction.
        try:
            _transaction.write_cached_objects()
        except Exception:
            # Refused or failed before anything of it is on disk, e.g.
            # a site that went into maintenance meanwhile. It is over:
            # left in its slot, the next object of this process joined
            # it, with the object locks still held and the changes of
            # this one in its session.
            remove_transaction()
            _transaction.rollback()
            _transaction.remove()
            _transaction.release_object_locks()
            raise
        # Mark transaction as not active anymore.
        _transaction.active = False
        # Spool transaction.
        if write:
            try:
                _transaction._write()
            except Exception as e:
                log_msg = _("Failed to save transaction: {id}: {error}", log=True)[1]
                log_msg = log_msg.format(id=_transaction.id, error=e)
                logger.critical(log_msg)
                remove_transaction()
                # Nothing of it is committed: the index changes live in
                # the DB session only (with row locks on postgres), and
                # the object locks would block these objects for the
                # life of the process. A failing rollback must not keep
                # the locks or hide the error of the spool.
                try:
                    _transaction.rollback()
                except Exception as rollback_error:
                    log_msg = _("Failed to roll back transaction: {id}: {error}", log=True)[1]
                    log_msg = log_msg.format(id=_transaction.id, error=rollback_error)
                    logger.critical(log_msg)
                _transaction.remove()
                _transaction.release_object_locks()
                config.raise_exception()
                # Raised, not returned: transaction() handed the result
                # of the method on and the caller saw a change that
                # was never stored.
                msg = _("Failed to save transaction: {id}: {error}")
                msg = msg.format(id=_transaction.id, error=e)
                raise OTPmeException(msg) from e
        # Commit transaction. For running transactions we dont need to modify
        # index DB anymore because of a currently active DB transaction.
        try:
            _transaction.commit(write=write)
        except Exception as e:
            log_msg = _("Failed to end transaction: {id}: {error}", log=True)[1]
            log_msg = log_msg.format(id=_transaction.id, error=e)
            logger.critical(log_msg, exc_info=True)
            remove_transaction()
            # The journal stays where it is. It used to be removed right
            # here, which threw away the one thing that could still
            # finish the job: a commit that failed halfway through has
            # done part of its work, and replay_transactions() is what
            # does the rest. Without it the half done state was
            # permanent.
            log_msg = _("Keeping the journal of the failed transaction for a replay: {id}", log=True)[1]
            log_msg = log_msg.format(id=_transaction.id)
            logger.critical(log_msg)
            config.raise_exception()
            msg = _("Failed to commit transaction: {id}: {error}. Kept for a replay.")
            msg = msg.format(id=_transaction.id, error=e)
            raise OTPmeException(msg) from e
        # Remove transaction after successful commit.
        remove_transaction()
        # Delete transaction.
        _transaction.remove()
    finally:
        _transaction.release_lock()

    if config.debug_level(DEBUG_SLOT) > 0:
        log_msg = _("Ended transaction: {id}", log=True)[1]
        log_msg = log_msg.format(id=_transaction.id)
        logger.debug(log_msg)

def abort_transaction():
    """ Abort transaction. """
    # Remove transaction from list.
    _transaction = get_transaction()
    if not _transaction:
        log_msg = _("Uhhh, tried to abort not existing transaction.", log=True)[1]
        logger.warning(log_msg)
        return
    try:
        # Remove transaction.
        remove_transaction()
        # Rollback transaction.
        _transaction.rollback()
        # Delete transaction.
        _transaction.remove()
        # Release object locks.
        _transaction.release_object_locks()
    finally:
        _transaction.release_lock()
    if config.debug_level(DEBUG_SLOT) > 0:
        log_msg = _("Aborted transaction: {id}", log=True)[1]
        log_msg = log_msg.format(id=_transaction.id)
        logger.debug(log_msg)

def replay_transactions():
    """ Replay transactions.

    Returns the read OIDs of the objects a transaction changes whose
    replay failed. Such a transaction stays for the next try, and it is
    older than anything written now: a write that went on would be
    overwritten with the older state the moment the replay succeeds. So
    backend.write_config(), rename_object() and delete_object() refuse
    these objects until it did.
    """
    blocked_objects = set()
    # Will not replay transactions from within controld.
    # This would lead to open posix semaphores as root.
    if config.daemon_name == "controld":
        return blocked_objects
    # In the order they began, file and object transactions alike.
    for x_start, transaction_class, x in get_pending_transactions():
        is_file = transaction_class is FileTransaction
        # Get transaction.
        _transaction = transaction_class(id=x)
        # Ignore active transaction.
        if _transaction.is_active():
            if config.debug_level(DEBUG_SLOT) > 1:
                if is_file:
                    log_msg = _("Ignoring active transaction (file): {id}", log=True)[1]
                else:
                    log_msg = _("Ignoring active transaction (object): {id}", log=True)[1]
                log_msg = log_msg.format(id=_transaction.id)
                logger.debug(log_msg)
            continue
        # Lock transaction. Asked once and not waited for: a live
        # transaction holds its lock, and every read of an object comes
        # through here, so a wait is paid once per transaction of
        # somebody else on every read.
        try:
            _transaction.acquire_lock(timeout=0)
        except ObjectLocked:
            continue
        except LockWaitTimeout:
            continue
        try:
            # Remove finished or incomplete transaction.
            if not _transaction.exists():
                _transaction.remove()
                continue
            # Part of an object transaction: that one writes the object
            # again on its replay, from the same entry. Replaying both
            # wrote it twice, in whichever order the two were found.
            # remove() leaves the entry of the object transaction alone.
            if is_file and _transaction.from_object_transaction():
                if config.debug_level(DEBUG_SLOT) > 0:
                    log_msg = _("Dropping transaction of an object transaction, which replays it: {transaction}", log=True)[1]
                    log_msg = log_msg.format(transaction=x)
                    logger.debug(log_msg)
                _transaction.remove()
                continue
            # Load transaction.
            try:
                _transaction.read()
            except NotFound:
                continue
            except Exception as e:
                config.raise_exception()
                log_msg = _("Failed to load transaction: {transaction}: {error}", log=True)[1]
                log_msg = log_msg.format(transaction=x, error=e)
                logger.critical(log_msg)
                continue
            if config.debug_level(DEBUG_SLOT) > 0:
                if is_file:
                    log_msg = _("Replaying transaction (file): {transaction}", log=True)[1]
                else:
                    log_msg = _("Replaying transaction (object): {transaction}", log=True)[1]
                log_msg = log_msg.format(transaction=x)
                logger.debug(log_msg)
            # Commit transaction.
            try:
                _transaction.replay()
            except Exception as e:
                blocked_objects |= get_transaction_objects(_transaction)
                config.raise_exception()
                log_msg = _("Failed to replay transaction: {id}: {error}", log=True)[1]
                log_msg = log_msg.format(id=_transaction.id, error=e)
                logger.critical(log_msg)
                continue
            # Delete transaction.
            _transaction.remove()
        finally:
            _transaction.release_lock()
    return blocked_objects

def transaction(func):
    """ Decorator to handle transaction for class method. """
    def wrapper(*args, **kwargs):
        try:
            callback = kwargs['callback']
        except Exception:
            callback = default_callback
        start_transaction = True
        # Make sure we do not try to start another transaction
        # (e.g. on recursive method call).
        _transaction = get_transaction()
        if _transaction:
            start_transaction = False
        if start_transaction:
            begin_transaction(callback=callback)
        # Run function.
        try:
            result = func(*args, **kwargs)
        except Exception:
            if start_transaction:
                try:
                    abort_transaction()
                except Exception as abort_err:
                    log_msg = _("abort_transaction failed after wrapped exception: {error}", log=True)[1]
                    log_msg = log_msg.format(error=abort_err)
                    logger.critical(log_msg)
            raise
        if start_transaction:
            if result is False:
                abort_transaction()
            else:
                end_transaction()
        return result

    # Update func/method.
    functools.update_wrapper(wrapper, func)
    if not hasattr(wrapper, '__wrapped__'):
        # Python 2.7
        wrapper.__wrapped__ = func

    return wrapper

class BaseTransaction(object):
    """ Base transaction. """
    def __init__(self, transaction_type, name=None, id=None, uuid=None, lock_type=None,
        no_disk_writes=False, no_index_writes=False, **kwargs):
        if id:
            self.id = id
            self.uuid = id.split(":")[1]
            self.pid = id.split(":")[2]
        else:
            if uuid:
                self.uuid = uuid
            else:
                self.uuid = stuff.gen_uuid()
            # Set PID of writing process.
            self.pid = os.getpid()
            self.id = f"{time.time()}:{self.uuid}:{self.pid}"
        self.name = name
        self.status = "new"
        self._lock = None
        self._replay = False
        self.lock_type = lock_type
        self.spool_dir = os.path.join(FILE_TRANSACTIONS_DIR, self.id)
        self.journal = []
        self.journal_entries = {}
        # We do not use 0 as start because sorting files by name will end in
        # wrong order (e.g. 0 10 11 12 ...).
        self.journal_counter = 1000
        self.journal_file_extension = "action"

        self.cluster_journal = []
        self.cluster_journal_entries = {}
        self.cluster_journal_counter = 1000
        self.journal_file_extension = "action"
        # If no disk writes is enabled we will not do any changes on
        # disk but add/del objects to/from index DB (without commit).
        self.no_disk_writes = no_disk_writes
        # If no index writes is enabled we will skip any DB operation.
        self.no_index_writes = no_index_writes
        self.transaction_type = transaction_type
        if self.name:
            self.log_name = f"{self.transaction_type}: {self.name} ({self.id})"
        else:
            self.log_name = f"{self.transaction_type}: {self.id}"
        self.compression = "lz4"

    @property
    def cluster_journal_dir(self):
        """ The cluster journal, in the spool directory of this transaction.

        Asked of the spool directory each time. It was set once, in
        __init__(), from the one a file transaction has, and
        ObjectTransaction puts its own somewhere else only afterwards: the
        cluster journal of every object transaction was written to
        files/<id>/cluster_journal. That is a file transaction without a
        status file to every replay, which removed it as incomplete --
        holding the lock of a file transaction, which nobody held -- while
        the object transaction was still writing into it: "No such file or
        directory: .../files/<id>/cluster_journal/1006-cluster_write.action"
        on a mass add (2026-11-21). And what an object transaction
        left there after its commit lay there until a replay took it.
        """
        return os.path.join(self.spool_dir, "cluster_journal")

    def index_add(self, object_id, **kwargs):
        """ Add OID to index. """
        action = "index_add"
        journal_file = self.get_journal_file(action)
        journal_entry = {
                        'action'        : action,
                        'object_id'     : object_id.full_oid,
                        'kwargs'        : kwargs,
                        'journal_file'  : journal_file,
                        }
        self.journal.append(self.journal_counter)
        self.journal_entries[str(self.journal_counter)] = journal_entry
        self.journal_counter += 1

    def index_del(self, object_id, **kwargs):
        """ Delete OID from index. """
        action = "index_del"
        journal_file = self.get_journal_file(action)
        journal_entry = {
                        'action'        : action,
                        'object_id'     : object_id.full_oid,
                        'kwargs'        : kwargs,
                        'journal_file'  : journal_file,
                        }
        self.journal.append(self.journal_counter)
        self.journal_entries[str(self.journal_counter)] = journal_entry
        self.journal_counter += 1

    def _index_add(self, object_id, **kwargs):
        """ Add object to index. """
        from .file import index_add
        try:
            index_add(object_id, **kwargs)
        except Exception as e:
            log_msg = _("Error creating index for object: {object_id}: {error}", log=True)[1]
            log_msg = log_msg.format(object_id=object_id, error=e)
            logger.critical(log_msg)
            config.raise_exception()
            # On: a commit that goes on drops the journal entry, and
            # nothing would add the entry again.
            raise

    def _index_del(self, object_id, **kwargs):
        """ Remove object from index. """
        from .file import index_del
        try:
            index_del(object_id, **kwargs)
        except Exception as e:
            log_msg = _("Error removing index for object: {object_id}: {error}", log=True)[1]
            log_msg = log_msg.format(object_id=object_id, error=e)
            logger.critical(log_msg)
            config.raise_exception()
            raise

    def cluster_write(self, object_uuid, object_id, index_journal,
        acl_journal, full_index_update=False, full_acl_update=False,
        wait_for_write=True):
        """ Cluster write action. """
        action = "cluster_write"
        journal_file = self.get_cluster_journal_file(action)
        journal_entry = {
                        'action'            : action,
                        'object_uuid'       : object_uuid,
                        'object_id'         : object_id.full_oid,
                        'object_type'       : object_id.object_type,
                        'acl_journal'       : list(acl_journal),
                        'index_journal'     : list(index_journal),
                        'full_index_update' : full_index_update,
                        'full_acl_update'   : full_acl_update,
                        'wait_for_write'    : wait_for_write,
                        'journal_file'      : journal_file,
                        }
        self.cluster_journal.append(self.journal_counter)
        self.cluster_journal_entries[str(self.journal_counter)] = journal_entry
        self.cluster_journal_counter += 1

    def cluster_delete(self, object_uuid, object_id, wait_for_write=True):
        """ Cluster delete action. """
        action = "cluster_delete"
        journal_file = self.get_cluster_journal_file(action)
        journal_entry = {
                        'action'        : action,
                        'object_uuid'   : object_uuid,
                        'object_id'     : object_id.full_oid,
                        'wait_for_write': wait_for_write,
                        'journal_file'  : journal_file,
                        }
        self.cluster_journal.append(self.journal_counter)
        self.cluster_journal_entries[str(self.journal_counter)] = journal_entry
        self.cluster_journal_counter += 1

    def cluster_rename(self, object_uuid, object_id, new_object_id):
        """ Cluster rename action. """
        action = "cluster_rename"
        journal_file = self.get_cluster_journal_file(action)
        journal_entry = {
                        'action'        : action,
                        'object_uuid'   : object_uuid,
                        'old_object_id' : object_id.full_oid,
                        'new_object_id' : new_object_id.full_oid,
                        'journal_file'  : journal_file,
                        }
        self.cluster_journal.append(self.journal_counter)
        self.cluster_journal_entries[str(self.journal_counter)] = journal_entry
        self.cluster_journal_counter += 1

    def handle_cluster_write(self, journal_entry):
        from otpme.lib.daemon.clusterd import cluster_sync_object
        object_id = journal_entry['object_id']
        object_uuid = journal_entry['object_uuid']
        object_type = journal_entry['object_type']
        acl_journal = journal_entry['acl_journal']
        index_journal = journal_entry['index_journal']
        full_acl_update = journal_entry['full_acl_update']
        full_index_update = journal_entry['full_index_update']
        wait_for_write = journal_entry['wait_for_write']
        object_id = oid.get(object_id)
        if self._replay:
            wait_for_write = False
        if not config.wait_for_cluster_writes:
            wait_for_write = False
        event_data = cluster_sync_object(action="write",
                                        object_uuid=object_uuid,
                                        object_id=object_id,
                                        object_type=object_type,
                                        acl_journal=acl_journal,
                                        index_journal=index_journal,
                                        full_acl_update=full_acl_update,
                                        full_index_update=full_index_update,
                                        wait_for_write=wait_for_write)
        return event_data

    def handle_cluster_delete(self, journal_entry):
        from otpme.lib.daemon.clusterd import cluster_sync_object
        object_uuid = journal_entry['object_uuid']
        object_id = journal_entry['object_id']
        object_id = oid.get(object_id)
        object_type = object_id.object_type
        wait_for_write = journal_entry['wait_for_write']
        if self._replay:
            wait_for_write = False
        if not config.wait_for_cluster_writes:
            wait_for_write = False
        event_data = cluster_sync_object(action="delete",
                                        object_uuid=object_uuid,
                                        object_id=object_id,
                                        object_type=object_type,
                                        wait_for_write=wait_for_write)
        return event_data

    def handle_cluster_rename(self, journal_entry):
        from otpme.lib.daemon.clusterd import cluster_sync_object
        old_object_id = journal_entry['old_object_id']
        old_object_id = oid.get(old_object_id)
        object_uuid = journal_entry['object_uuid']
        new_object_id = journal_entry['new_object_id']
        new_object_id = oid.get(new_object_id)
        object_type = old_object_id.object_type
        wait_for_write = True
        if self._replay:
            wait_for_write = False
        if not config.wait_for_cluster_writes:
            wait_for_write = False
        event_data = cluster_sync_object(action="rename",
                                        object_uuid=object_uuid,
                                        old_object_id=old_object_id,
                                        object_type=object_type,
                                        new_object_id=new_object_id,
                                        wait_for_write=wait_for_write)
        return event_data

    def handle_cluster_journal(self):
        cluster_events = {}
        for x in self.cluster_journal:
            journal_entry = self.cluster_journal_entries[str(x)]
            action = journal_entry['action']
            journal_file = journal_entry['journal_file']

            if config.debug_level("transaction_actions") > 0:
                log_msg = _("Applying action: {action}: {log_name}", log=True)[1]
                log_msg = log_msg.format(action=action, log_name=self.log_name)
                logger.debug(log_msg)

            if action == "cluster_write":
                if not self.no_disk_writes:
                    cluster_event, timestamp = self.handle_cluster_write(journal_entry)
                    object_id = journal_entry['object_id']
                    if cluster_event:
                        object_id = journal_entry['object_id']
                        cluster_events[cluster_event] = (object_id, timestamp)
            elif action == "cluster_delete":
                if not self.no_disk_writes:
                    cluster_event, timestamp = self.handle_cluster_delete(journal_entry)
                    if cluster_event:
                        object_id = journal_entry['object_id']
                        cluster_events[cluster_event] = (object_id, timestamp)
            elif action == "cluster_rename":
                if not self.no_disk_writes:
                    cluster_event, timestamp = self.handle_cluster_rename(journal_entry)
                    if cluster_event:
                        object_id = journal_entry['old_object_id']
                        cluster_events[cluster_event] = (object_id, timestamp)
            else:
                msg = _("Unknown transaction action: {action}")
                msg = msg.format(action=action)
                raise OTPmeException(msg)

            if not self.no_disk_writes:
                self._remove_file(journal_file)

        if not cluster_events:
            return

        log_msg = _("Waiting for cluster events...", log=True)[1]
        logger.debug(log_msg)
        for x in cluster_events:
            object_id = cluster_events[x][0]
            timestamp = cluster_events[x][1]
            log_msg = _("Waiting for cluster event: {object_id} ({timestamp})", log=True)[1]
            log_msg = log_msg.format(object_id=object_id, timestamp=timestamp)
            logger.debug(log_msg)
            try:
                x.wait(timeout=30)
            except TimeoutReached:
                log_msg = _("Timeout waiting for cluster write: {object_id} ({timestamp})", log=True)[1]
                log_msg = log_msg.format(object_id=object_id, timestamp=timestamp)
                logger.warning(log_msg)
            else:
                log_msg = _("Got cluster event: {object_id} ({timestamp})", log=True)[1]
                log_msg = log_msg.format(object_id=object_id, timestamp=timestamp)
                logger.debug(log_msg)
            finally:
               x.unlink()
        log_msg = _("Finished waiting for cluster events...", log=True)[1]
        logger.debug(log_msg)

    def exists(self):
        """ Check if transaction exists. """
        if os.path.exists(self.status_file):
            return True
        return False

    def begin(self):
        """ Start transaction.

        The lock first, the spool directory second. The directory is
        what makes this transaction visible to everybody else, and a
        replay takes every transaction it finds, is able to lock and
        does not know as active: a missing or still empty status file
        reads as an incomplete transaction and it removes the whole
        directory (replay_transactions, _remove_incomplete_transaction).
        A transaction we are just starting looks exactly like that, so
        it must not be findable before we hold its lock.

        Being in one of the slots of current_job_transactions is no
        help here, because begin_transaction() puts it there after this
        method returns. The lock is what another thread or process has
        to ask, and it is an flock, so it answers for both.
        """
        self.acquire_lock()
        try:
            self.set_status("new")
        except Exception:
            self.release_lock()
            raise

    def acquire_lock(self, **kwargs):
        """ Lock transaction. """
        try:
            self._lock = locking.acquire_lock(lock_type=self.lock_type,
                                                lock_id=self.id,
                                                **kwargs)
        except LockWaitTimeout as err:
            msg = _("Transaction is locked: {id} ({lock_type})")
            msg = msg.format(id=self.id, lock_type=self.lock_type)
            raise ObjectLocked(msg) from err

    def release_lock(self):
        """ Release transaction lock. """
        if not self._lock:
            msg = _("Tried to release released transaction lock.")
            raise OTPmeException(msg)
        self._lock.release_lock()

    def _write_object_file(self, config_file, object_config, full_data_update=None):
        """ Write object data to file. """
        # Try to write object file.
        try:
            return filetools.write_data_file(filename=config_file,
                                        object_config=object_config,
                                        full_data_update=full_data_update,
                                        user=config.user,
                                        group=config.group,
                                        mode=0o770)
        except Exception as e:
            log_msg = _("Error writing config file: {config_file}: {error}", log=True)[1]
            log_msg = log_msg.format(config_file=config_file, error=e)
            logger.critical(log_msg)
            # Passed on whatever the debug options say. The commit has to
            # fail here: carried on, it updated the index, removed the
            # journal entry and then the transaction, and an object file
            # that was not written was left with nothing to replay it
            # from. Failed, a transaction that is written stays for
            # replay_transactions().
            raise

    def get_journal_file(self, action):
        """ Build journal spool file path. """
        filename = f"{self.journal_counter}-{action}.{self.journal_file_extension}"
        journal_file = os.path.join(self.journal_dir, filename)
        return journal_file

    def get_cluster_journal_file(self, action):
        """ Build journal spool file path. """
        filename = f"{self.cluster_journal_counter}-{action}.{self.journal_file_extension}"
        journal_file = os.path.join(self.cluster_journal_dir, filename)
        return journal_file

    def _remove_incomplete_transaction(self, ignore_status=False, quiet=False):
        """ Remove incomplete (written to disk) transaction. """
        if self.no_disk_writes:
            return
        incomplete = False
        if not ignore_status:
            if self.status != "written":
                incomplete = True
        if os.path.exists(self.status_file):
            if os.path.getsize(self.status_file) == 0:
                incomplete = True
        else:
            incomplete = True
        if incomplete:
            if not quiet:
                log_msg = _("Removing incomplete transaction: {log_name}", log=True)[1]
                log_msg = log_msg.format(log_name=self.log_name)
                logger.debug(log_msg)
            self.remove()
        return incomplete

    def is_active(self):
        """ Whether somebody is working on this transaction.

        Not the same question as "does its process still exist", which
        is what this used to ask (stuff.check_pid). A daemon runs for
        weeks, so every transaction a failed commit left behind was
        answered with yes and never replayed -- and those are exactly
        the ones that have to be. It also answered yes where a pid had
        been handed out again to somebody else.

        A transaction of this process is active while it sits in one of
        the slots of current_job_transactions: begin_transaction() puts
        it there and end_transaction() takes it out, failure and all.
        Asked over all slots and not only our own, because they are per
        thread (multiprocessing.get_id() carries the thread id) and a
        transaction of another thread of this process is not ours to
        replay.

        For a transaction of another process the answer is no, and the
        lock decides -- every caller tries acquire_lock(timeout=0)
        right after this one. A live transaction holds its lock from
        begin() until end_transaction() gives it back in its finally,
        and the lock is an flock, so a process that died does not hold
        it any more.

        The pid is not asked at all. One of another process cannot be in
        our slots, so it would only say the same thing twice -- and the
        pid of a transaction read back from its id is a string, which
        made that comparison easy to get wrong.
        """
        # A copy: another thread may be starting or ending one of its
        # own while we walk them.
        for own_transaction in list(current_job_transactions.values()):
            if own_transaction.id == self.id:
                return True
        return False

    def set_status(self, status):
        """ Write transaction status to disk. """
        # Set status.
        self.status = status
        # Transaction meta data.
        transaction_meta = f"{self.status};{self.name};{self.uuid}"
        # Create spool directory.
        if not os.path.exists(self.spool_dir):
            self._create_dir(self.spool_dir)
        # Write status file.
        filetools.create_file(path=self.status_file,
                            content=transaction_meta,
                            user=config.user,
                            group=config.group,
                            mode=0o660)
    def read(self):
        """ Read transaction from disk. """
        if self._remove_incomplete_transaction(ignore_status=True):
            raise NotFound()
        # Read transaction name. A status file that is gone by now is a
        # transaction its process removed while we looked at it: done,
        # not broken.
        try:
            status_data = filetools.read_file(self.status_file)
        except FileNotFoundError:
            raise NotFound() from None
        except Exception as e:
            msg = _("Error reading transaction status: {status_file}: {error}")
            msg = msg.format(status_file=self.status_file, error=e)
            raise OTPmeException(msg) from e
        # Decode transaction meta data.
        try:
            self.status, \
            self.name, \
            self.uuid = status_data.split(";")
            msg = _("Invalid transaction status data: {status_data}")
            msg = msg.format(status_data=status_data)
            if self.status is None:
                raise OTPmeException(msg)
            if self.pid is None:
                raise OTPmeException(msg)
            if self.name is None:
                raise OTPmeException(msg)
        except Exception as e:
            # Cut off, by a power failure while it was being written:
            # incomplete, like a status that is not "written" below. That
            # is safe to remove, as nothing was done yet -- the commit
            # starts only once the status is all there. Kept, it was read
            # and refused on every read of an object, for good.
            msg = _("Error decoding transaction status data: {status_file}: {error}")
            msg = msg.format(status_file=self.status_file, error=e)
            logger.warning(msg)
            if not self.is_active():
                self.remove()
            raise NotFound() from e

        # Break if transaction is incomplete.
        if self.status != "written":
            if not self.is_active():
                self.remove()
            raise NotFound()

        # Read transaction journal.
        journal_files = []
        files_sorted = filetools.list_dir(self.journal_dir)
        for x in sorted(files_sorted):
            journal_file = os.path.join(self.journal_dir, x)
            journal_files.append(journal_file)
        # No journal, no transaction.
        if not journal_files:
            self._remove_incomplete_transaction()
            return

        for x in journal_files:
            if config.debug_level("transaction_files") > 0:
                log_msg = _("Reading transaction data from disk: {file}", log=True)[1]
                log_msg = log_msg.format(file=x)
                logger.debug(log_msg)
            try:
                file_content = filetools.read_file(path=x,
                                                read_mode="rb",
                                                compression=self.compression)
            except Exception as e:
                config.raise_exception()
                msg = _("Error reading transaction: {file}: {error}")
                msg = msg.format(file=x, error=e)
                raise OTPmeException(msg) from e

            journal_entry = json.loads(file_content)

            self.journal.append(self.journal_counter)
            self.journal_entries[str(self.journal_counter)] = journal_entry
            self.journal_counter += 1

        # Read transaction cluster journal.
        journal_files = []
        files_sorted = filetools.list_dir(self.cluster_journal_dir)
        for x in sorted(files_sorted):
            journal_file = os.path.join(self.cluster_journal_dir, x)
            journal_files.append(journal_file)

        for x in journal_files:
            if config.debug_level("transaction_files") > 0:
                log_msg = _("Reading transaction cluster data from disk: {file}", log=True)[1]
                log_msg = log_msg.format(file=x)
                logger.debug(log_msg)
            try:
                file_content = filetools.read_file(path=x,
                                                read_mode="rb",
                                                compression=self.compression)
            except Exception as e:
                config.raise_exception()
                msg = _("Error reading transaction: {file}: {error}")
                msg = msg.format(file=x, error=e)
                raise OTPmeException(msg) from e

            journal_entry = json.loads(file_content)

            self.cluster_journal.append(self.cluster_journal_counter)
            self.cluster_journal_entries[str(self.cluster_journal_counter)] = journal_entry
            self.cluster_journal_counter += 1

    def _write_journal(self):
        """ Write transaction journal to disk. """
        # No need to write empty transaction to disk.
        if self.journal_counter == 0:
            msg, log_msg = _("Not writing emtpy transaction to disk: {log_name}", log=True)
            msg = msg.format(log_name=self.log_name)
            log_msg = log_msg.format(log_name=self.log_name)
            if config.debug_level(DEBUG_SLOT) > 0:
                logger.debug(log_msg)
            raise EmptyTransaction(msg)

        if config.debug_level("transaction_files") > 0:
            log_msg = _("Writing transaction to disk: {spool_dir}", log=True)[1]
            log_msg = log_msg.format(spool_dir=self.spool_dir)
            logger.debug(log_msg)

        # Mark transaction as currently saving to disk.
        self.set_status("saving")

        if not os.path.exists(self.journal_dir):
            self._create_dir(self.journal_dir)

        # Write transaction.
        for x in self.journal:
            # Get journal entry.
            journal_entry = self.journal_entries[str(x)]
            # Encode data.
            file_content = json.dumps(journal_entry)
            # Get spool file.
            journal_file = journal_entry['journal_file']

            if config.debug_level("transaction_files") > 0:
                log_msg = _("Writing transaction data to disk: {journal_file} ({name})", log=True)[1]
                log_msg = log_msg.format(journal_file=journal_file, name=self.name)
                logger.debug(log_msg)

            # Write object to spool file.
            filetools.create_file(path=journal_file,
                                content=file_content,
                                user=config.user,
                                group=config.group,
                                mode=0o660,
                                compression=self.compression)

        if not os.path.exists(self.cluster_journal_dir):
            self._create_dir(self.cluster_journal_dir)

        # Write transaction.
        for x in self.cluster_journal:
            # Get journal entry.
            journal_entry = self.cluster_journal_entries[str(x)]
            # Encode data.
            file_content = json.dumps(journal_entry)
            # Get spool file.
            journal_file = journal_entry['journal_file']

            if config.debug_level("transaction_files") > 0:
                log_msg = _("Writing transaction cluster data to disk: {journal_file} ({name})", log=True)[1]
                log_msg = log_msg.format(journal_file=journal_file, name=self.name)
                logger.debug(log_msg)

            # Write object to spool file.
            filetools.create_file(path=journal_file,
                                content=file_content,
                                user=config.user,
                                group=config.group,
                                mode=0o660,
                                compression=self.compression)
    def _write(self):
        """ Write transaction to disk. """
        # Mark transaction as completely written to disk.
        self.set_status("written")
        if config.debug_level("transaction_files") > 0:
            log_msg = _("Transaction succesfully written to disk: {log_name}", log=True)[1]
            log_msg = log_msg.format(log_name=self.log_name)
            logger.debug(log_msg)

    def _create_dir(self, directory):
        """ Create dir. """
        if os.path.exists(directory):
            return
        try:
            filetools.create_dir(path=directory,
                                user=config.user,
                                group=config.group,
                                mode=0o770)
        except FileExistsError:
            pass
        except Exception as e:
            log_msg = _("Error creating directory: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            logger.critical(log_msg)
            config.raise_exception()
            raise

    def _remove_file(self, filepath):
        """ Remove file. """
        if not os.path.islink(filepath):
            if not os.path.exists(filepath):
                return
        try:
            filetools.delete(filepath)
        except Exception as e:
            log_msg = _("Error removing file '{filepath}: {error}", log=True)[1]
            log_msg = log_msg.format(filepath=filepath, error=e)
            logger.critical(log_msg)
            config.raise_exception()
            raise

    def remove(self):
        """ Delete transaction spool directory. """
        if not os.path.exists(self.spool_dir):
            return
        if config.debug_level("transaction_files") > 0:
            log_msg = _("Removing transaction: {log_name}", log=True)[1]
            log_msg = log_msg.format(log_name=self.log_name)
            logger.debug(log_msg)
        try:
            shutil.rmtree(self.spool_dir)
        except FileNotFoundError:
            # Removed by somebody else in the meantime, which is what
            # we were about to do.
            pass
        except Exception as e:
            log_msg = _("Failed to remove transaction: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            logger.critical(log_msg)

class FileTransaction(BaseTransaction):
    """ File backend write transaction. """
    def __init__(self, name=None, id=None, commit_files=None, **kwargs):
        super().__init__("file", name=name, id=id,
                            lock_type=F_TRANSACTION_LOCK_TYPE, **kwargs)
        self.journal_dir = os.path.join(self.spool_dir, "journal")
        self.commits_dir = os.path.join(self.spool_dir, "parents")
        self.status_file = os.path.join(self.spool_dir, "transaction.status")
        self.commit_files = commit_files

    def begin(self):
        """ Start transaction. """
        object_transaction = get_transaction(active=None)
        if object_transaction:
            object_transaction.add_file_transaction(self)
        # Call parent class method.
        super().begin()
        if not self.commit_files:
            return
        for x in self.commit_files:
            self.add_commit_file(x)

    def from_object_transaction(self):
        """ Whether this one writes an object for an object transaction.

        Said by its commit files, which are linked from begin() on and
        go only with a commit that went through. While they are there,
        the object transaction has the object in its journal as well and
        writes it again on its replay.
        """
        return bool(filetools.list_dir(self.commits_dir))

    def add_commit_file(self, commit_file):
        """ Add commit file to transaction. """
        x_filename = stuff.gen_md5(commit_file)
        x_commit_file = os.path.join(self.commits_dir, x_filename)
        if os.path.exists(x_commit_file):
            return
        if not os.path.exists(self.commits_dir):
            self._create_dir(self.commits_dir)
        try:
            filetools.symlink(commit_file, x_commit_file)
        except Exception as e:
            log_msg = _("Failed to add commit file: {commit_file}: {error}", log=True)[1]
            log_msg = log_msg.format(commit_file=commit_file, error=e)
            logger.critical(log_msg)

    def _write(self):
        """ Write file transaction to disk. """
        # Will ignore emtpy transaction.
        try:
            self._write_journal()
        except EmptyTransaction:
            return
        # Call parent class write method to finalize write.
        return super()._write()

    def write_object_file(self, object_id, config_file,
        object_config, full_data_update=None):
        """ Write object config file. """
        action = "write_object_file"
        journal_file = self.get_journal_file(action)
        object_config = stuff.copy_object(object_config)
        journal_entry = {
                        'action'            : action,
                        'object_id'         : object_id.read_oid,
                        'config_file'       : config_file,
                        'object_config'     : object_config,
                        'journal_file'      : journal_file,
                        'full_data_update'  : full_data_update,
                        }
        self.journal.append(self.journal_counter)
        self.journal_entries[str(self.journal_counter)] = journal_entry
        self.journal_counter += 1

    def create_dir(self, directory):
        """ Create directory. """
        action = "create_dir"
        journal_file = self.get_journal_file(action)
        journal_entry = {
                        'action'        : action,
                        'directory'     : directory,
                        'journal_file'  : journal_file,
                        }
        self.journal.append(self.journal_counter)
        self.journal_entries[str(self.journal_counter)] = journal_entry
        self.journal_counter += 1

    def move(self, src_dir, dst_dir):
        """ Move directory. """
        action = "move"
        journal_file = self.get_journal_file(action)
        journal_entry = {
                        'action'        : action,
                        'src_dir'       : src_dir,
                        'dst_dir'       : dst_dir,
                        'journal_file'  : journal_file,
                        }
        self.journal.append(self.journal_counter)
        self.journal_entries[str(self.journal_counter)] = journal_entry
        self.journal_counter += 1

    def remove_dir(self, directory, **kwargs):
        """ Move directory. """
        action = "remove_dir"
        journal_file = self.get_journal_file(action)
        journal_entry = {
                        'action'        : action,
                        'directory'     : directory,
                        'kwargs'        : kwargs,
                        'journal_file'  : journal_file,
                        }
        self.journal.append(self.journal_counter)
        self.journal_entries[str(self.journal_counter)] = journal_entry
        self.journal_counter += 1

    def remove_file(self, filepath, **kwargs):
        """ Move file. """
        action = "remove_file"
        journal_file = self.get_journal_file(action)
        journal_entry = {
                        'action'        : action,
                        'filepath'      : filepath,
                        'kwargs'        : kwargs,
                        'journal_file'  : journal_file,
                        }
        self.journal.append(self.journal_counter)
        self.journal_entries[str(self.journal_counter)] = journal_entry
        self.journal_counter += 1

    def update_nsscache(self, object_id, nsscache_action):
        """ Update object in nsscache. """
        action = "update_nsscache"
        journal_file = self.get_journal_file(action)
        journal_entry = {
                        'action'            : action,
                        'nsscache_action'   : nsscache_action,
                        'object_id'         : object_id.full_oid,
                        'journal_file'      : journal_file,
                    }
        self.journal_entries[str(self.journal_counter)] = journal_entry
        self.journal.append(self.journal_counter)
        self.journal_counter += 1

    def _move(self, src_dir, dst_dir):
        """ Move directory. """
        if self._replay:
            if not os.path.exists(src_dir):
                if os.path.exists(dst_dir):
                    return
        try:
            shutil.move(src_dir, dst_dir)
        except Exception as e:
            log_msg = _("Error renaming directory: {src_dir} > {dst_dir}: {error}", log=True)[1]
            log_msg = log_msg.format(src_dir=src_dir, dst_dir=dst_dir, error=e)
            logger.critical(log_msg)
            config.raise_exception()
            # On, as all the helpers of _commit() but the nsscache one:
            # the journal entry has to stay for the replay. Gone, the
            # commit counted as done and the index pointed to a path
            # that was not there.
            raise

    def _remove_dir(self, directory, recursive=False, remove_non_empty=False):
        """ Remove directory. """
        if not os.path.exists(directory):
            return
        try:
            filetools.remove_dir(directory,
                            recursive=recursive,
                            remove_non_empty=remove_non_empty)
        except Exception as e:
            log_msg = _("Error removing directory '{directory}: {error}", log=True)[1]
            log_msg = log_msg.format(directory=directory, error=e)
            logger.critical(log_msg)
            config.raise_exception()
            raise

    def _update_nsscache(self, object_id, nsscache_action):
        """ Update nsscache. """
        try:
            nsscache.update_object(object_id, nsscache_action)
        except Exception as e:
            log_msg = _("Error while nsscache action '{nsscache_action}: {error}", log=True)[1]
            log_msg = log_msg.format(nsscache_action=nsscache_action, error=e)
            logger.critical(log_msg)
            config.raise_exception()

    def commit(self, **kwargs):
        """ Commit write and commit journal. """
        config.active_transactions.append(self)
        try:
            if not self.no_disk_writes:
                if self.status != "written":
                    self._write()
            try:
                result = self._commit(**kwargs)
            except Exception as e:
                msg = _("Failed to commit transaction: {log_name}: {error}")
                msg = msg.format(log_name=self.log_name, error=e)
                config.raise_exception()
                raise OTPmeException(msg) from e
            return result
        finally:
            try:
                config.active_transactions.remove(self)
            except ValueError:
                pass

    def _commit(self):
        """ Commit journal. """
        # Remove incomplete (written to disk) transaction.
        if self._remove_incomplete_transaction():
            return

        if config.debug_level("transaction_files") > 0:
            log_msg = _("Commiting transaction: {log_name}", log=True)[1]
            log_msg = log_msg.format(log_name=self.log_name)
            logger.debug(log_msg)

        for x in self.journal:
            journal_entry = self.journal_entries[str(x)]
            action = journal_entry['action']
            journal_file = journal_entry['journal_file']

            if config.debug_level("transaction_actions") > 0:
                log_msg = _("Applying action: {action}: {log_name}", log=True)[1]
                log_msg = log_msg.format(action=action, log_name=self.log_name)
                logger.debug(log_msg)

            if action == "index_add":
                if not self.no_index_writes:
                    object_id = journal_entry['object_id']
                    object_id = oid.get(object_id)
                    kwargs = journal_entry['kwargs']
                    autocommit = True
                    if self.no_disk_writes:
                        autocommit = False
                    kwargs['autocommit'] = autocommit
                    self._index_add(object_id, **kwargs)
            elif action == "index_del":
                if not self.no_index_writes:
                    object_id = journal_entry['object_id']
                    object_id = oid.get(object_id)
                    kwargs = journal_entry['kwargs']
                    autocommit = True
                    if self.no_disk_writes:
                        autocommit = False
                    kwargs['autocommit'] = autocommit
                    self._index_del(object_id, **kwargs)
            elif action == "create_dir":
                if not self.no_disk_writes:
                    directory = journal_entry['directory']
                    self._create_dir(directory)
            elif action == "write_object_file":
                if not self.no_disk_writes:
                    object_id = journal_entry['object_id']
                    config_file = journal_entry['config_file']
                    object_config = journal_entry['object_config']
                    full_data_update = journal_entry['full_data_update']
                    # The create_dir entry before this one is gone once
                    # it was done, whether the directory got created or
                    # not. Without it a replay could never write here.
                    if self._replay:
                        self._create_dir(os.path.dirname(config_file))
                    self._write_object_file(config_file, object_config,
                                            full_data_update=full_data_update)
            elif action == "move":
                if not self.no_disk_writes:
                    src_dir = journal_entry['src_dir']
                    dst_dir = journal_entry['dst_dir']
                    self._move(src_dir, dst_dir)
            elif action == "remove_dir":
                if not self.no_disk_writes:
                    kwargs = journal_entry['kwargs']
                    directory = journal_entry['directory']
                    self._remove_dir(directory, **kwargs)
            elif action == "remove_file":
                if not self.no_disk_writes:
                    filepath = journal_entry['filepath']
                    self._remove_file(filepath)
            elif action == "update_nsscache":
                if not self.no_disk_writes:
                    object_id = journal_entry['object_id']
                    object_id = oid.get(object_id)
                    nsscache_action = journal_entry['nsscache_action']
                    self._update_nsscache(object_id, nsscache_action)
            else:
                msg = _("Unknown transaction action: {action}")
                msg = msg.format(action=action)
                raise OTPmeException(msg)

            if not self.no_disk_writes:
                self._remove_file(journal_file)

        # Handle cluster actions.
        self.handle_cluster_journal()

        if not self.no_disk_writes:
            # Remove commit files we got from object transaction.
            self.remove_commit_files()

    def replay(self, **kwargs):
        """ Replay transaction. """
        self._replay = True
        try:
            result = self._commit(**kwargs)
        except Exception as e:
            msg = _("Failed to replay transaction: {log_name}: {error}")
            msg = msg.format(log_name=self.log_name, error=e)
            config.raise_exception()
            raise OTPmeException(msg) from e
        finally:
            self._replay = False
        return result

    def remove_commit_files(self):
        """ Remove commit files (e.g. object transaction journal files). """
        if self.no_disk_writes:
            return
        try:
            commit_files = filetools.list_dir(self.commits_dir)
        except Exception:
            commit_files = []
        for x in commit_files:
            commit_link = os.path.join(self.commits_dir, x)
            if os.path.exists(commit_link):
                # Get symlink destination. We use readlink() instead of
                # realpath() because the symlink may be a symlink to another
                # symlink (e.g. overlay object).
                commit_file = os.readlink(commit_link)
                self._remove_file(commit_file)
            self._remove_file(commit_link)

    def remove(self):
        """ Delete transaction.

        Without its commit files. Those are the entries of the object
        transaction this one writes an object for, and they go with a
        commit that went through, which _commit() does at its end. This
        removed them as well, on every way here: after a failed write
        (file.write()), and for a transaction left in "new" or "saving"
        by a crash (read(), _remove_incomplete_transaction()). The object
        transaction was then replayed without the object, and the change
        to it was gone.
        """
        return super().remove()

class ObjectTransaction(BaseTransaction):
    """ Object transaction. """
    def __init__(self, name=None, id=None, callback=default_callback, **kwargs):
        super().__init__("object", name=name, id=id,
                            lock_type=O_TRANSACTION_LOCK_TYPE, **kwargs)
        self.spool_dir = os.path.join(OBJECT_TRANSACTIONS_DIR, self.id)
        self.journal_dir = os.path.join(self.spool_dir, "journal")
        self.deleted_objects_dir = os.path.join(self.spool_dir, "deleted")
        self.status_file = os.path.join(self.spool_dir, "transaction.status")
        # Indicates active transaction.
        self.active = False
        self.encoding = None
        # Transaction journal.
        self.journal_objects = {}
        self.journal_oid_uuid = {}
        # Modified objects.
        self.modified_objects = []
        # The same by read OID, to answer "do we know this one" without
        # walking the list. A transaction that touches many objects
        # searched a list that grew with every one of them, which made
        # it slower the longer it ran (OID.__eq__() per entry).
        self._modified_object_ids = set()
        self.locked_objects = []
        self.lock_caller = "transaction"
        self.reset_modified_objects = []
        self.callback = callback
        # Sign cache.
        self.sign_cache = {}
        # File transactions.
        self.file_transactions = []
        # Whether a change in memory has asked for the maintenance mode
        # yet, see OTPmeBaseObject.check_maintenance_once().
        self.maintenance_checked = False
        # Run when everything is committed, see add_after_commit().
        self.after_commit_actions = []
        # Get DB session.
        _index = config.get_index_module()
        self.session = _index.get_db_connection()

    def add_file_transaction(self, transaction):
        self.file_transactions.append(transaction)

    def add_after_commit(self, action):
        """ Run <action> once when this transaction is committed: the
        files, the index and the cluster journal are written then.
        Object._write() runs inside commit() before all that, so whoever
        reads the backend from another process there (e.g. controld for
        the FreeRADIUS clients) still got the old state. The same action
        twice runs once. """
        if action in self.after_commit_actions:
            return
        self.after_commit_actions.append(action)

    def run_after_commit_actions(self):
        """ Run the actions added with add_after_commit(). One that fails
        is logged and does not stop the others: the commit is done. """
        actions = self.after_commit_actions
        self.after_commit_actions = []
        for action in actions:
            try:
                action()
            except Exception as e:
                log_msg = _("Action after commit failed: {action}: {error}", log=True)[1]
                log_msg = log_msg.format(action=getattr(action, "__name__", action), error=e)
                logger.critical(log_msg)

    def index_add(self, *args, **kwargs):
        # Add action to journal.
        super().index_add(*args, **kwargs)
        # Disable autocommit.
        kwargs['autocommit'] = False
        # Add object to index.
        return self._index_add(*args, **kwargs)

    def index_del(self, *args, **kwargs):
        # Add action to journal.
        super().index_del(*args, **kwargs)
        # Disable autocommit.
        kwargs['autocommit'] = False
        # Delete object from index.
        return self._index_del(*args, **kwargs)

    def _drop_index_of_deleted_objects(self):
        """ Remove the index entries of objects this transaction deleted.

        For after a rollback: the files are gone, so the entries have to
        go with them. Said out loud, because getting here means a commit
        failed halfway through and somebody should look at why.
        """
        deleted_objects = getattr(self, "deleted_objects", None)
        if not deleted_objects:
            return
        for object_id in deleted_objects:
            # In the failure path of a commit: the error that brought us
            # here is the one to raise, not this one (in the log
            # already), and the other entries still go.
            try:
                self._index_del(object_id, autocommit=True)
            except Exception:
                continue
        log_msg = _("Removed {count} index entries of objects a failed transaction had already deleted: {log_name}", log=True)[1]
        log_msg = log_msg.format(count=len(deleted_objects),
                                log_name=self.log_name)
        logger.critical(log_msg)

    def cache_modified_object(self, o):
        """ Add modified object to transaction cache. """
        # Make sure OID cache is up to date.
        if o.uuid:
            self.journal_oid_uuid[o.uuid] = o.oid.full_oid
            self.journal_oid_uuid[o.oid.read_oid] = o.uuid
        object_id = o.oid.read_oid or str(o.oid)
        if object_id in self._modified_object_ids:
            return
        self._modified_object_ids.add(object_id)
        self.modified_objects.append(o.oid)

    def cache_locked_object(self, o):
        """ Add locked object to transaction cache.

        Asked of the list and not of a set of OIDs beside it, unlike
        the modified objects above. The OID of an object changes when
        it is renamed, and an object is cached here more than once
        while that happens: a set keyed by the OID it had the first
        time does not recognise it the second time, puts it in again,
        and the release below then releases the same lock twice --
        which is not a lock this caller holds anymore, so the second
        one raises. The list compares whole objects, and an object
        compares by the OID it has now (OTPmeObject.__eq__()), so it
        recognises itself throughout.

        It costs a walk over the list per call, and that is affordable
        here: only objects locked with full=True land in it.
        """
        if o in self.locked_objects:
            return
        self.locked_objects.append(o)

    def release_object_locks(self):
        """ Give back the locks of the cached objects, once.

        Called on the way out of commit(), whether it worked or not. A
        failed commit used to keep them: commit() released them only
        after session.commit(), the error path only rolled back and
        raised. Nothing is served by holding them from there. The
        journal stays for the replay, and the replay takes no object
        locks -- while holding them blocks every later operation on
        those very objects for as long as this process lives, which for
        a daemon means weeks. abort_transaction() gives them back
        unconditionally as well.

        Emptying the list first makes a second call do nothing, so the
        error path can ask again without releasing anything twice (the
        lock refuses a release from a caller it does not know).

        One lock that cannot be given back must not stop the others,
        and on the error path it must not replace the exception we are
        on our way out with, so each one is on its own.
        """
        locked_objects = self.locked_objects
        self.locked_objects = []
        for o in locked_objects:
            try:
                o.release_lock(lock_caller=self.lock_caller)
            except Exception as e:
                log_msg = _("Failed to release object lock: {object_id}: {error}", log=True)[1]
                log_msg = log_msg.format(object_id=o.oid, error=e)
                logger.warning(log_msg)

    def add_sign_cache(self, object_id, user_uuid, signer_key, **kwargs):
        """ Add public key to transaction. """
        action = "add_sign_cache"
        if config.debug_level("transaction_actions") > 0:
            log_msg = _("Transaction action: {action}: {object_id}: {log_name}", log=True)[1]
            log_msg = log_msg.format(action=action, object_id=object_id, log_name=self.log_name)
            logger.debug(log_msg)
        # Get spool file.
        journal_file = self.get_journal_file(action)
        # Add key to transaction sign cache.
        self.sign_cache[user_uuid] = signer_key
        # Add journal entry.
        journal_entry = {
                        'action'        : action,
                        'object_id'     : object_id.full_oid,
                        'user_uuid'     : user_uuid,
                        'kwargs'        : kwargs,
                        'journal_file'  : journal_file,
                    }
        self.journal_entries[str(self.journal_counter)] = journal_entry
        self.journal.append(self.journal_counter)
        self.journal_counter += 1

    def get_sign_cache(self, object_id, user_uuid, **kwargs):
        """ Add public key to transaction. """
        action = "get_sign_cache"
        if config.debug_level("transaction_actions") > 0:
            log_msg = _("Transaction action: {action}: {object_id}: {log_name}", log=True)[1]
            log_msg = log_msg.format(action=action, object_id=object_id, log_name=self.log_name)
            logger.debug(log_msg)
        # Try to get key.
        try:
            signer_key = self.sign_cache[user_uuid]
        except Exception:
            signer_key = None
        return signer_key

    def del_sign_cache(self, object_id, user_uuid, **kwargs):
        """ Del public key from transaction. """
        action = "del_sign_cache"
        if config.debug_level("transaction_actions") > 0:
            log_msg = _("Transaction action: {action}: {object_id}: {log_name}", log=True)[1]
            log_msg = log_msg.format(action=action, object_id=object_id, log_name=self.log_name)
            logger.debug(log_msg)
        # Del key from transaction sign cache.
        try:
            self.sign_cache.pop(user_uuid)
        except Exception:
            pass
        # Get spool file.
        journal_file = self.get_journal_file(action)
        # Add journal entry.
        journal_entry = {
                        'action'        : action,
                        'object_id'     : object_id.full_oid,
                        'user_uuid'     : user_uuid,
                        'kwargs'        : kwargs,
                        'journal_file'  : journal_file,
                    }
        self.journal_entries[str(self.journal_counter)] = journal_entry
        self.journal.append(self.journal_counter)
        self.journal_counter += 1

    def write_cached_objects(self):
        """ Write cached objects. """
        from otpme.lib import cache
        cached_objects = []
        for object_id in list(self.modified_objects):
            o = cache.get_modified_object(object_id)
            if not config.no_backend_writes:
                cache.remove_modified_object(object_id)
            if not o or not o._modified:
                continue
            cached_objects.append(o)
        if config.debug_level(DEBUG_SLOT) > 0:
            if cached_objects:
                log_msg = _("Writing cached transaction objects...", log=True)[1]
                logger.debug(log_msg)
        modified_objects = []
        for o in cached_objects:
            if not o._modified:
                continue
            if config.debug_level(DEBUG_SLOT) > 0:
                log_msg = _("Writing cached object: {object}: {log_name}", log=True)[1]
                log_msg = log_msg.format(object=o, log_name=self.log_name)
                logger.debug(log_msg)
            # Write modified object.
            try:
                o._write(callback=self.callback)
            except Exception as e:
                log_msg = _("Failed to write object: {object}: {error}", log=True)[1]
                log_msg = log_msg.format(object=o, error=e)
                logger.critical(log_msg)
                raise
            modified_objects.append(o.oid)
        if cached_objects:
            if config.debug_level(DEBUG_SLOT) > 0:
                log_msg = _("Written {count} cached objects: {log_name}", log=True)[1]
                log_msg = log_msg.format(count=len(modified_objects), log_name=self.log_name)
                logger.debug(log_msg)
        self.reset_modified_objects += set(cached_objects)
        #return set(cached_objects)

    def get_oid(self, uuid, full=True, instance=False):
        """ Get OID of object. """
        try:
            full_oid = self.journal_oid_uuid[uuid]
        except Exception:
            return
        need_instance = False
        if not full:
            need_instance = True
        if instance:
            need_instance = True
        if need_instance:
            x_oid = oid.get(full_oid)
        if instance:
            return x_oid
        if not full:
            return x_oid.read_oid
        return full_oid

    def _add_object(self, object_id, object_config):
        """ Add object to journal. """
        read_oid = object_id.read_oid
        full_oid = object_id.full_oid
        x_oc = stuff.copy_object(object_config)
        try:
            object_configs = self.journal_objects[read_oid]
        except KeyError:
            object_configs = []
        object_configs.append(x_oc)
        self.journal_objects[read_oid] = object_configs
        # Handle UUID/OID mapping.
        try:
            object_uuid = x_oc['UUID']
        except Exception:
            return
        self.journal_oid_uuid[object_uuid] = full_oid
        self.journal_oid_uuid[read_oid] = object_uuid

    def dismiss_object(self, object_id):
        """ Remove object from journal. """
        read_oid = object_id.read_oid
        full_oid = object_id.full_oid
        for x in list(self.journal):
            journal_entry = self.journal_entries[str(x)]
            try:
                x_oid = journal_entry['object_id']
            except Exception:
                continue
            if x_oid != full_oid:
                continue
            self.journal.remove(x)
        try:
            self.modified_objects.remove(object_id)
        except Exception:
            pass
        self._modified_object_ids.discard(read_oid)
        try:
            self.journal_objects.pop(read_oid)
        except Exception:
            pass
        try:
            object_uuid = self.journal_oid_uuid.pop(read_oid)
            self.journal_oid_uuid.pop(object_uuid)
        except Exception:
            pass

    def add_object(self, object_id, object_config, **kwargs):
        """ Add object to transaction. """
        action = "add"
        if config.debug_level("transaction_actions") > 0:
            log_msg = _("Transaction action: {action}: {object_id}: {log_name}", log=True)[1]
            log_msg = log_msg.format(action=action, object_id=object_id, log_name=self.log_name)
            logger.debug(log_msg)
        # Get spool file.
        journal_file = self.get_journal_file(action)
        # Make sure we use a copy to prevent changing of object config
        # while its cached.
        object_config = stuff.copy_object(object_config)
        # Add object.
        self._add_object(object_id, object_config)
        # Add journal entry.
        journal_entry = {
                        'action'        : action,
                        'object_id'     : object_id.full_oid,
                        'object_config' : object_config,
                        'kwargs'        : kwargs,
                        'journal_file'  : journal_file,
                    }
        self.journal_entries[str(self.journal_counter)] = journal_entry
        self.journal.append(self.journal_counter)
        self.journal_counter += 1

    def get_object(self, object_id, parameters=None):
        """ Get object from transaction. """
        action = "get"
        if config.debug_level("transaction_actions") > 0:
            log_msg = _("Transaction action: {action}: {object_id}: {log_name}", log=True)[1]
            log_msg = log_msg.format(action=action, object_id=object_id, log_name=self.log_name)
            logger.debug(log_msg)
        read_oid = object_id.read_oid
        # Try to get object from cache.
        try:
            object_config = self.journal_objects[read_oid][-1]
        except Exception:
            return
        # A new dict with the parameters asked for. Filtered in place,
        # the config this transaction holds shrank to them: the next
        # read got e.g. only CHECKSUM and SYNC_CHECKSUM, and a commit
        # without another write would have written just that. Renaming
        # the token of the session ran into it -- config.auth_token read
        # the token back without TOKEN_TYPE.
        if parameters:
            object_config = {x: object_config[x]
                            for x in object_config
                            if x in parameters}
        return object_config

    def rename_object(self, object_id, new_object_id, **kwargs):
        """ Rename object transaction. """
        from .file import read
        action = "rename"
        if config.debug_level("transaction_actions") > 0:
            log_msg = _("Transaction action: {action}: {object_id} > {new_object_id}: {log_name}", log=True)[1]
            log_msg = log_msg.format(action=action, object_id=object_id, new_object_id=new_object_id, log_name=self.log_name)
            logger.debug(log_msg)
        object_config = self.get_object(object_id)
        if not object_config:
            object_config = read(object_id)
        object_uuid = object_config['UUID']
        # Remove old object data from transaction.
        self.dismiss_object(object_id)
        # Make sure we use a copy to prevent changing of object config
        # while its cached.
        object_config = stuff.copy_object(object_config)
        # Ad new object to transaction.
        self._add_object(new_object_id, object_config)
        # Get spool file.
        journal_file = self.get_journal_file(action)
        # Add journal entry.
        journal_entry = {
                        'action'            : action,
                        'kwargs'            : kwargs,
                        'uuid'              : object_uuid,
                        'old_oid'           : object_id.full_oid,
                        'new_oid'           : new_object_id.full_oid,
                        'journal_file'      : journal_file,
                    }
        self.journal_entries[str(self.journal_counter)] = journal_entry
        self.journal.append(self.journal_counter)
        self.journal_counter += 1

    def delete_object(self, object_id, **kwargs):
        """ Delete object transaction. """
        from .file import read
        action = "delete"
        if config.debug_level("transaction_actions") > 0:
            log_msg = _("Transaction action: {action}: {object_id}: {log_name}", log=True)[1]
            log_msg = log_msg.format(action=action, object_id=object_id, log_name=self.log_name)
            logger.debug(log_msg)
        # Get object config of object to be deleted.
        object_config = read(object_id)
        # The object may have been deleted while waiting for the write lock.
        if not object_config:
            return
        # Get spool file.
        journal_file = self.get_journal_file(action)
        # Add journal entry.
        journal_entry = {
                        'action'        : action,
                        'kwargs'        : kwargs,
                        'object_id'     : object_id.full_oid,
                        'object_config' : object_config,
                        'journal_file'  : journal_file,
                    }
        self.journal_entries[str(self.journal_counter)] = journal_entry
        self.journal.append(self.journal_counter)
        self.journal_counter += 1

    def object_exists(self, object_id):
        """ Check if object exists in transaction. """
        action = "exists"
        if config.debug_level("transaction_actions") > 0:
            log_msg = _("Transaction action: {action}: {object_id}: {log_name}", log=True)[1]
            log_msg = log_msg.format(action=action, object_id=object_id, log_name=self.log_name)
            logger.debug(log_msg)
        read_oid = object_id.read_oid
        if read_oid in self.journal_objects:
            return True
        return False

    #def read_object(self, object_file):
    #    """ Read object from disk. """
    #    try:
    #        object_config_json = filetools.read_file(object_file)
    #    except Exception as e:
    #        log_msg = ("Error reading journal file: %(object_file)s: "
    #            "%(error)s" % {"object_file":object_file, "error":e})
    #        logger.critical(log_msg)
    #        config.raise_exception()
    #    # Decode object config.
    #    object_config = json.loads(object_config_json)
    #    return object_config

    def _write(self):
        """ Write object transaction to disk. """
        # Will not write empty transaction to disk.
        try:
            self._write_journal()
        except EmptyTransaction:
            return
        if config.debug_level("transaction_files") > 0:
            log_msg = _("Transaction data successful written to disk: {log_name}", log=True)[1]
            log_msg = log_msg.format(log_name=self.log_name)
            logger.debug(log_msg)
        # Call parent class write method to finalize write.
        return super()._write()

    def begin(self):
        """ Start transaction. """
        # Call parent class method.
        super().begin()
        # Start nested transaction.
        self.session.begin_nested()

    def commit(self, write=True, no_index_writes=True):
        """ Commit write and commit journal. """
        from otpme.lib.backend import outdate_object
        config.active_transactions.append(self)
        try:
            if write:
                if self.status != "written":
                    self._write()

            if config.debug_level("transaction_files") > 0:
                log_msg = _("Commiting transaction: {log_name}", log=True)[1]
                log_msg = log_msg.format(log_name=self.log_name)
                logger.debug(log_msg)

            # Start commit.
            try:
                added_objects, \
                deleted_objects = self._commit(no_index_writes=no_index_writes)
                # Commit DB transaction two times because of nested transaction.
                # https://docs.sqlalchemy.org/en/14/orm/session_transaction.html#nested-transaction
                #
                # In here with _commit(), because this is the write that
                # makes the index agree with what _commit() did to the
                # files. It used to sit in an else of its own, where a
                # failure was answered by nothing but the session.close()
                # below -- and closing a session rolls back what was not
                # committed, while the files of the deleted objects were
                # already gone. That leaves an index entry for a file
                # that is not there, which is the one direction that
                # does not heal itself.
                self.session.commit()
                self.session.commit()
            except Exception:
                # Rollback DB transaction on error.
                self.session.rollback()
                # And then take back what the rollback brought back.
                #
                # _commit() applies the journal entry by entry, so a
                # failure in the middle leaves everything before it
                # done -- files of deleted objects are gone. Their index
                # entries live in this session only, so the rollback
                # puts them back: an index entry for a file that is not
                # there any more. That is the one direction that does
                # not heal itself. end_transaction() used to throw the
                # journal away on this path, so nothing replayed it, and
                # every read of that object failed until somebody ran
                # "otpme-tool index fix". The other direction is
                # harmless: a file without an index entry comes back
                # with an index rebuild.
                # Dropping one that is already gone costs nothing:
                # index_del() asks for the entry first (file.index_del).
                self._drop_index_of_deleted_objects()
                raise
            finally:
                # Close DB session.
                self.session.close()

            # Reset modified flag.
            for o in self.reset_modified_objects:
                o.reset_modified()
                cache.add_instance(o)
            # Release object locks.
            self.release_object_locks()

            # Outdate objects in caches.
            for x in deleted_objects:
                cache_type = None
                if self._replay:
                    cache_type = "all"
                outdate_object(x, cache_type=cache_type)
            for x in added_objects:
                cache_type = None
                if self._replay:
                    cache_type = "all"
                outdate_object(x, cache_type=cache_type)

            # Handle cluster actions after local objects written.
            self.handle_cluster_journal()

            # Remove status file to indicate finished transaction.
            self._remove_file(self.status_file)

            # Everything is written now, locally and in the cluster.
            self.run_after_commit_actions()

            if config.debug_level("transaction_files") > 0:
                log_msg = _("Transaction commited successful: {log_name}", log=True)[1]
                log_msg = log_msg.format(log_name=self.log_name)
                logger.debug(log_msg)
        except Exception:
            # Give back the object locks here too, see
            # release_object_locks(). Not in the finally below, so the
            # successful commit keeps releasing them where it does now,
            # before the caches are outdated and the cluster journal
            # goes out -- holding them over those two is a change this
            # fix does not need to make.
            self.release_object_locks()
            raise
        finally:
            try:
                config.active_transactions.remove(self)
            except ValueError:
                pass

    def _commit(self, no_index_writes=True):
        """ Commit transaction. """
        from .file import write
        from .file import rename
        from .file import delete
        #from otpme.lib.cache import index_cache

        #index_cache.invalidate()

        added_objects = []
        # On the object itself, because a failure in the middle of this
        # loop has to be able to say which objects are really gone, see
        # _drop_index_of_deleted_objects().
        self.deleted_objects = deleted_objects = []
        for x in self.journal:
            commit_files = []
            journal_entry = self.journal_entries[str(x)]
            action = journal_entry['action']
            journal_file = journal_entry['journal_file']
            try:
                kwargs = journal_entry['kwargs']
            except KeyError:
                kwargs = {}

            if action == "index_add":
                if not no_index_writes:
                    object_id = journal_entry['object_id']
                    object_id = oid.get(object_id)
                    kwargs = journal_entry['kwargs']
                    self._index_add(object_id, **kwargs)
                    self._remove_file(journal_file)
            elif action == "index_del":
                # Only where the index is ours to write, which is a
                # replay. In the ordinary commit the entry was already
                # taken out of the DB session when the delete was asked
                # for, and the delete of the files below says so
                # (no_exists_check=True).
                #
                # Applying it here as well would make the outcome
                # independent of whether that live change took effect --
                # and that is exactly the trace we are following, so it
                # is not done. See the comment in file.index_del().
                if not no_index_writes:
                    object_id = journal_entry['object_id']
                    object_id = oid.get(object_id)
                    kwargs = journal_entry['kwargs']
                    self._index_del(object_id, **kwargs)
                    self._remove_file(journal_file)
            elif action == "add":
                object_id = journal_entry['object_id']
                object_config = journal_entry['object_config']
                kwargs = journal_entry['kwargs']
                # Get OID.
                object_id = oid.get(object_id)
                # Add commit files to be removed by file transaction.
                commit_files.append(journal_file)
                if config.debug_level(DEBUG_SLOT) > 0:
                    log_msg = _("Applying object transaction (write): {object_id}: {log_name}", log=True)[1]
                    log_msg = log_msg.format(object_id=object_id, log_name=self.log_name)
                    logger.debug(log_msg)
                # Do not cluster write again.
                kwargs['cluster'] = False
                write(object_id, object_config,
                        parent_dir_check=False,
                        commit_files=commit_files,
                        no_index_writes=no_index_writes,
                        transaction_replay=self._replay,
                        **kwargs)
                added_objects.append(object_id)

            if action == "delete":
                object_id = journal_entry['object_id']
                object_config = journal_entry['object_config']
                kwargs = journal_entry['kwargs']
                # Do not cluster delete again.
                kwargs['cluster'] = False
                # Get OID.
                object_id = oid.get(object_id)
                # Add commit files to be removed by file transaction.
                commit_files.append(journal_file)
                if config.debug_level(DEBUG_SLOT) > 0:
                    log_msg = _("Applying object transaction (delete): {object_id}: {log_name}", log=True)[1]
                    log_msg = log_msg.format(object_id=object_id, log_name=self.log_name)
                    logger.debug(log_msg)
                # At this point object does not exist in index anymore.
                # So we have to pass no_exists_check=True.
                delete(object_id,
                    commit_files=commit_files,
                    no_index_writes=no_index_writes,
                    transaction_replay=self._replay,
                    no_exists_check=True,
                    **kwargs)
                deleted_objects.append(object_id)

            if action == "rename":
                old_oid = journal_entry['old_oid']
                old_oid = oid.get(object_id=old_oid)
                object_uuid = journal_entry['uuid']
                new_oid = journal_entry['new_oid']
                new_oid = oid.get(object_id=new_oid)
                kwargs = journal_entry['kwargs']
                # Do not cluster rename again.
                kwargs['cluster'] = False
                if config.debug_level(DEBUG_SLOT) > 0:
                    log_msg = _("Applying object transaction (rename): {old_oid} > {new_oid}: {log_name}", log=True)[1]
                    log_msg = log_msg.format(old_oid=old_oid, new_oid=new_oid, log_name=self.log_name)
                    logger.debug(log_msg)
                # Add commit files to be removed by file transaction.
                commit_files.append(journal_file)
                # Rename object.
                rename(old_oid, new_oid,
                    object_uuid=object_uuid,
                    commit_files=commit_files,
                    transaction_replay=self._replay,
                    no_index_writes=no_index_writes,
                    **kwargs)
                deleted_objects.append(old_oid)

            if action == "add_sign_cache":
                object_id = journal_entry['object_id']
                object_id = oid.get(object_id=object_id)
                user_uuid = journal_entry['user_uuid']
                if config.debug_level(DEBUG_SLOT) > 0:
                    log_msg = _("Applying object transaction (add sign cache): {object_id}: {log_name}", log=True)[1]
                    log_msg = log_msg.format(object_id=object_id, log_name=self.log_name)
                    logger.debug(log_msg)
                signer_key = self.get_sign_cache(object_id, user_uuid)
                sign_key_cache.add_cache(object_id, signer_key)
                self._remove_file(journal_file)

            if action == "del_sign_cache":
                object_id = journal_entry['object_id']
                object_id = oid.get(object_id=object_id)
                if config.debug_level(DEBUG_SLOT) > 0:
                    log_msg = _("Applying object transaction (del sign cache): {object_id}: {log_name}", log=True)[1]
                    log_msg = log_msg.format(object_id=object_id, log_name=self.log_name)
                    logger.debug(log_msg)
                try:
                    sign_key_cache.del_cache(object_id)
                except UnknownOID:
                    pass

        return added_objects, deleted_objects

    def rollback(self):
        if not self.session:
            return
        self.session.rollback()
        self.session.close()

    def replay(self):
        """ Replay transaction. """
        self._replay = True
        # Commit object transaction.
        try:
            result = self.commit(no_index_writes=False)
        finally:
            self._replay = False
        return result

    def remove_file_transactions(self):
        """ Remove related file transactions. """
        for file_transaction in self.file_transactions:
            file_transaction.remove()

    def remove(self):
        """ Delete transaction. """
        self.remove_file_transactions()
        return super().remove()

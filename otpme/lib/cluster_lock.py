# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" Locks that hold across the nodes of a site.

Only for the few places that ask for one by name. The object lock in
locking.py is a flock and holds on one node only; its cluster flag does
nothing since the cluster locks of 2023 were taken out (de4effabc).
Those locked on every peer, each node starting with itself, so two
nodes after the same object waited on each other. And the peer held a
flock in the worker that got the request, so the release had to come
in on that same worker.

Here only the master node keeps locks. A lock is an entry in a shared
dict on the master: who holds it, and until when. It is not a flock,
so it belongs to no worker: the release may come in on any worker of
clusterd, and a holder that dies leaves an entry that runs out by
itself.

A node that becomes master does not know the locks the one before gave
out. It gives none until the longest of them must have run out, see
MAX_TTL.

That is a minute after every master failover, and longer while there
is no master at all. A caller that must not stop for it, a login,
asks for fallback: with no master that gives locks, it takes a flock
on this node, as before there were cluster locks.
"""
import os
import time

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import locking
from otpme.lib import connections
from otpme.lib import multiprocessing

from otpme.lib.exceptions import *

# The flock on the master that makes look and write one step. Held for
# the length of one request, so it never leaves the worker that took it.
LOCK_TYPE = "cluster_lock"
locking.register_lock_type(LOCK_TYPE, module=__file__)
# The flock of a ClusterLock with fallback when no master gives locks.
LOCAL_LOCK_TYPE = "cluster_lock_local"
locking.register_lock_type(LOCAL_LOCK_TYPE, module=__file__)

# The longest a lock is given for, in seconds. Also how long a new
# master waits before it gives any.
MAX_TTL = 60
# How long a holder asks for, unless it says otherwise.
DEFAULT_TTL = 30
# How long to wait for a lock that is held, in seconds.
DEFAULT_TIMEOUT = 10
# Between two asks while a lock is held.
POLL_INTERVAL = 0.05
# For the connection to the master, in seconds. A master that went
# down is not waited for long by a lock with fallback.
CONNECT_TIMEOUT = 3

MASTER_SINCE_KEY = "master_since"

class ClusterLockRefused(OTPmeException):
    """ The master gives no locks now: we are not it, or it is new. """
    pass

def _entry_key(lock_id):
    # Apart from MASTER_SINCE_KEY, whatever the lock ID is.
    return f"lock:{lock_id}"

def _get_entry(table, key):
    try:
        entry = table.get(key)
    except KeyError:
        return None
    return entry

def became_master(now=None):
    """ Note when this node became master: no locks for MAX_TTL from now. """
    if now is None:
        now = time.time()
    multiprocessing.cluster_locks[MASTER_SINCE_KEY] = now

def master_since(table, now):
    """ When this node became master, as far as the table knows.

    A table without it is new, after redis or memcached started: what
    the locks given before were is gone with it.
    """
    try:
        since = table[MASTER_SINCE_KEY]
    except KeyError:
        since = None
    if since is None:
        since = now
        table[MASTER_SINCE_KEY] = since
    return since

def grant(lock_id, owner, ttl=DEFAULT_TTL):
    """ On the master: give the lock to owner, if nobody else holds it.

    Returns True if owner holds it now, also if it did before (the TTL
    starts again then), False if somebody else does. Raises
    ClusterLockRefused if this node gives no locks now.
    """
    if not config.master_node:
        msg = _("Not the master node.")
        raise ClusterLockRefused(msg)
    table = multiprocessing.cluster_locks
    now = time.time()
    since = master_since(table, now)
    if now - since < MAX_TTL:
        msg = _("Master node for less than {seconds} seconds.")
        msg = msg.format(seconds=MAX_TTL)
        raise ClusterLockRefused(msg)
    ttl = min(int(ttl), MAX_TTL)
    if ttl <= 0:
        msg = _("Invalid lock TTL: {ttl}")
        msg = msg.format(ttl=ttl)
        raise OTPmeException(msg)
    key = _entry_key(lock_id)
    _lock = locking.acquire_lock(lock_type=LOCK_TYPE, lock_id=lock_id)
    try:
        entry = _get_entry(table, key)
        if entry and entry['owner'] != owner and entry['expires'] > now:
            return False
        entry = {'owner': owner, 'expires': now + ttl}
        table.add(key=key, value=entry, expire=ttl)
    finally:
        _lock.release_lock()
    return True

def release(lock_id, owner):
    """ Give the lock back. Only its owner can.

    Not only on the master: a master that lost the role still takes
    back what it gave, and it costs nothing.

    Returns False if owner did not hold it (any more).
    """
    table = multiprocessing.cluster_locks
    key = _entry_key(lock_id)
    _lock = locking.acquire_lock(lock_type=LOCK_TYPE, lock_id=lock_id)
    try:
        entry = _get_entry(table, key)
        if not entry or entry['owner'] != owner:
            return False
        try:
            table.delete(key)
        except KeyError:
            return False
    finally:
        _lock.release_lock()
    return True

class ClusterLock(object):
    """ A lock that holds across the nodes of the site.

    with ClusterLock("oidc_session:<uuid>"):
        ...

    Asks the master node. Raises LockWaitTimeout if the lock is still
    held after timeout seconds, and also if there is no master to ask
    in that time: a lock nobody could give is no lock.

    Hold it for less than ttl seconds. After that the master gives it to
    the next one, whether we are done or not.

    With fallback, no master that gives locks is not waited for: no
    master, a new one, or one we cannot reach. The lock is a flock on
    this node then, held until release(). Nodes in that state do not
    keep each other out, as before there were cluster locks. A lock
    that somebody else holds is waited for all the same.
    """
    def __init__(self, lock_id, ttl=DEFAULT_TTL, timeout=DEFAULT_TIMEOUT,
        fallback=False):
        self.lock_id = lock_id
        self.ttl = min(int(ttl), MAX_TTL)
        self.timeout = timeout
        self.fallback = fallback
        self.owner = stuff.gen_uuid()
        self.master = None
        self.conn = None
        self.local_lock = None
        self.logger = config.logger

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.release()

    def _close(self):
        """ Close the connection, after an error with it. """
        if self.conn is None:
            return
        try:
            self.conn.close()
        except Exception:
            pass
        self.conn = None

    def _get_conn(self, master):
        """ The connection to the clusterd of <master>.

        Kept open after the lock is given back, in the connection cache
        of this process (connections.get()): the next lock of this
        worker uses it again. A new one each time was a connect with
        TLS and key exchange for every lock -- every OTP push login and
        every OIDC /token. Not pinged when taken from the cache, see
        _ask() for one that was closed on the other side. """
        if self.conn is not None and self.master == master:
            return self.conn
        self._close()
        socket_uri = stuff.get_daemon_socket("clusterd", master)
        self.conn = connections.get("clusterd",
                                    ping=False,
                                    timeout=min(self.timeout, CONNECT_TIMEOUT),
                                    socket_uri=socket_uri,
                                    quiet_autoconnect=True,
                                    compress_request=False)
        self.master = master
        return self.conn

    def _send(self, conn, command):
        if command == "grant":
            return conn.cluster_lock(self.lock_id, self.owner, self.ttl)
        return conn.cluster_unlock(self.lock_id, self.owner)

    def _ask(self, master, command):
        """ Run grant() or release() on the master. """
        if master == config.host_data['name']:
            self.master = master
            if command == "grant":
                return grant(self.lock_id, self.owner, self.ttl)
            return release(self.lock_id, self.owner)
        conn = self._get_conn(master)
        # One an earlier lock used may have been closed by the master
        # since (idle timeout, restart). Asked once more on a new one,
        # and only then: a master that cannot be reached is not waited
        # for twice. Both may be asked again: grant() gives the lock to
        # the owner that holds it, release() of one given back already
        # says False, which nobody acts on.
        reused = getattr(conn, 'cluster_lock_used', False)
        try:
            result = self._send(conn, command)
        except Exception:
            if not reused:
                raise
            self._close()
            conn = self._get_conn(master)
            result = self._send(conn, command)
        conn.cluster_lock_used = True
        return result

    def _acquire_local(self, reason, deadline):
        """ The flock of a lock with fallback. """
        log_msg = _("No master gives cluster locks, locking on this node only: {lock_id}: {reason}", log=True)[1]
        log_msg = log_msg.format(lock_id=self.lock_id, reason=reason)
        self.logger.warning(log_msg)
        timeout = max(deadline - time.time(), POLL_INTERVAL)
        self.local_lock = locking.acquire_lock(lock_type=LOCAL_LOCK_TYPE,
                                            lock_id=self.lock_id,
                                            timeout=timeout)

    def acquire(self):
        deadline = time.time() + self.timeout
        last_error = None
        while True:
            master = config.get_master_node()
            if not master and self.fallback:
                self._acquire_local(_("No master node."), deadline)
                return
            if master:
                try:
                    granted = self._ask(master, "grant")
                except Exception as e:
                    # No master yet, a new one, or one we cannot reach.
                    # Any of these may be over in a moment.
                    self._close()
                    self.master = None
                    if self.fallback:
                        self._acquire_local(e, deadline)
                        return
                    last_error = e
                else:
                    if granted:
                        return
                    last_error = None
            if time.time() >= deadline:
                break
            time.sleep(POLL_INTERVAL)
        self._close()
        if last_error is None:
            msg = _("Cluster lock held by somebody else: {lock_id}")
            msg = msg.format(lock_id=self.lock_id)
        else:
            msg = _("No cluster lock: {lock_id}: {error}")
            msg = msg.format(lock_id=self.lock_id, error=last_error)
        raise LockWaitTimeout(msg)

    def release(self):
        """ Give the lock back.

        To the master that gave it, also if another one is master by
        now: only that one has the entry. If that does not work, the
        entry runs out after ttl seconds, so it is worth a warning and
        not more.
        """
        if self.local_lock is not None:
            local_lock = self.local_lock
            self.local_lock = None
            local_lock.release_lock()
            return
        master = self.master
        if master is None:
            return
        try:
            self._ask(master, "release")
        except Exception as e:
            log_msg = _("Failed to release cluster lock, it runs out by itself: {lock_id}: {error}", log=True)[1]
            log_msg = log_msg.format(lock_id=self.lock_id, error=e)
            self.logger.warning(log_msg)
            self._close()
        finally:
            # Left open in the connection cache for the next lock, see
            # _get_conn().
            self.conn = None
            self.master = None

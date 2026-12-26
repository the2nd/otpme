# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import gc
import os
import sys
import pwd
import grp
import mmap
import time
import atexit
import psutil
import signal
import struct
import posix_ipc
import threading
import traceback
#import functools
import setproctitle
import multiprocessing
from multiprocessing.managers import SyncManager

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

from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import filetools

from otpme.lib.exceptions import *

shared_objects = {}
FORK_LOCK = "fork"
LOCK_TYPE = "multiprocessing"
MODULE_PATH = "otpme.lib.multiprocessing"

REGISTER_BEFORE = []
REGISTER_AFTER = ["otpme.lib.encoding.base"]

pid = None
## Process name.
#proc_name = None
#proc_thread_id = None
cleanup_methods = []
atfork_methods = []
# Methods to run when the process ends. Registered with atexit as
# usual, and kept here as well so a process leaving through
# _hard_exit() runs them too -- that one never reaches the atexit
# callbacks, see there.
exit_methods = []
# Posix message queues to close on exit.
message_queues = []
# Posix semaphores to close on exit.
posix_semaphores = {}
# Python multiprocessing manager to use. This is only used within otpme-agent.
manager = None

# Clusterd events.
cluster_in_event = None
cluster_out_event = None
#cluster_lock_event = None
# Shared dict to handle objects to sync with peers.
cluster_votes = None
# Cluster locks acquired by clusterd.
cluster_read_locks = {}
cluster_write_locks = {}

# PID of the current process.
def register():
    """ Register module. """
    from otpme.lib import locking
    locking.register_lock_type(LOCK_TYPE, module=__file__)

def register_cleanup_method(method):
    global cleanup_methods
    cleanup_methods.append(method)

def register_at_exit(method):
    """ Register a method to run when the process ends.

    Use this instead of atexit.register(): it does that too, but also
    remembers the method for _hard_exit(), which children use to leave
    without the interpreter shutdown. Anything registered with atexit
    alone is skipped on that way out.
    """
    global exit_methods
    if method in exit_methods:
        return
    exit_methods.append(method)
    atexit.register(method)

def freeze_objects():
    """ Keep the garbage collector away from all objects we have now.

    Call this in a process that is about to fork, once everything the
    children need is loaded. A child shares the memory of its parent
    until one of them writes to it, and the garbage collector writes to
    every object it looks at. So the first full collection, no matter
    on which side, made a copy of nearly all of it: about 48 MB for
    each child, with 3 MB left when the objects are frozen.

    It has to be the parent: freezing in the child does not help while
    the parent goes on collecting.

    Frozen objects are still freed when nothing refers to them anymore.
    Only reference cycles among them stay, that is why we collect first.
    """
    gc.collect()
    gc.freeze()

def register_atfork_method(method):
    global atfork_methods
    atfork_methods.append(method)

def register_module_var(v_name, v_type):
    """ Register variable. """
    module = sys.modules[MODULE_PATH]
    setattr(module, v_name, v_type)

def add_to_clear_queue(queue, entry):
    """ Note in a shared dict that something is to be cleared.

    A key per entry, named after what it says, so the same thing asked
    for again is the same key. The clear queues were shared lists: one
    JSON value, read and written whole under one lock for every entry,
    and asked for duplicates with a tuple where JSON gives back lists, so
    they never found one. On a mass add of 8,700 users one held 18,652
    entries of which 4 differed, 16 workers queued behind its lock, and
    the run fell from 4.3 to 1.2 users per second (measured 2026-11-21).
    """
    key = stuff.gen_md5(json.dumps(entry))
    queue.add(key, entry)

def drain_clear_queue(queue):
    """ Yield what a clear queue holds, each entry taken out first.

    In that order: the same thing asked for again while it is being
    cleared is a new entry, and stays for the next round. One somebody
    else took in the meantime is theirs.
    """
    for key in list(queue.keys()):
        try:
            entry = queue.delete(key)
        except KeyError:
            continue
        yield entry

def register_shared_dict(name, clear=False, locking=False, pickle=False):
    """ Register shared dict. """
    global shared_objects
    if name in shared_objects:
        msg = _("Shared dict already registered: {name}")
        msg = msg.format(name=name)
        raise OTPmeException(msg)
    shared_objects[name] = {
                            'type'      : 'dict',
                            'clear'     : clear,
                            'locking'   : locking,
                            'pickle'    : pickle,
                        }
    fake_shared_dict = SharedDict(name)
    register_module_var(name, fake_shared_dict)

def register_shared_list(name, clear=False, locking=False, pickle=False):
    """ Register shared list. """
    global shared_objects
    if name in shared_objects:
        msg = _("Shared list already registered: {name}")
        msg = msg.format(name=name)
        raise OTPmeException(msg)
    shared_objects[name] = {
                            'type'      : 'list',
                            'clear'     : clear,
                            'locking'   : locking,
                            'pickle'    : pickle,
                        }
    fake_shared_list = SharedList(name)
    register_module_var(name, fake_shared_list)

def add_master_failover_blocker(name, blocker_id=None,
    auth_token=None, pid=None):
    """ Add blocker to prevent master failover while jobs are running. """
    if blocker_id is None:
        blocker_id = stuff.gen_uuid()
    if pid is None:
        pid = os.getpid()
    if auth_token is None:
        if config.auth_token:
            auth_token = config.auth_token.rel_path
    master_failover_blockers[blocker_id] = {
                                        'name'          : name,
                                        'start_time'    : time.time(),
                                        'auth_token'    : auth_token,
                                        'pid'           : pid,
                                        }
    return blocker_id

def del_master_failover_blocker(blocker_id):
    """ Remove master failover blocker. """
    try:
        master_failover_blockers.pop(blocker_id)
    except KeyError:
        pass

def get_master_failover_blocker():
    """ Get master failover blockers (e.g. running jobs). """
    blockers = {}
    all_blockers = dict(master_failover_blockers)
    for x in all_blockers:
        x_blocker = all_blockers[x]
        x_pid = x_blocker['pid']
        # Processes that died (e.g. killed) will not remove their blocker.
        # So we have to do it here to prevent a blocked master failover.
        if x_pid and not stuff.check_pid(x_pid):
            del_master_failover_blocker(x)
            continue
        blockers[x] = x_blocker
    return blockers

def add_service_shutdown_blocker(name, blocker_id=None,
    auth_token=None, pid=None):
    """ Add blocker to prevent service shutdown while jobs are running. """
    if blocker_id is None:
        blocker_id = stuff.gen_uuid()
    if pid is None:
        pid = os.getpid()
    if auth_token is None:
        if config.auth_token:
            auth_token = config.auth_token.rel_path
    service_shutdown_blockers[blocker_id] = {
                                        'name'          : name,
                                        'start_time'    : time.time(),
                                        'auth_token'    : auth_token,
                                        'pid'           : pid,
                                        }
    return blocker_id

def del_service_shutdown_blocker(blocker_id):
    """ Remove service shutdown blocker. """
    try:
        service_shutdown_blockers.pop(blocker_id)
    except KeyError:
        pass

def get_service_shutdown_blocker():
    """ Get service shutdown blockers (e.g. running auth jobs). """
    blockers = {}
    all_blockers = dict(service_shutdown_blockers)
    for x in all_blockers:
        x_blocker = all_blockers[x]
        x_pid = x_blocker['pid']
        # Processes that died (e.g. killed) will not remove their blocker.
        # So we have to do it here to prevent a blocked service shutdown.
        if x_pid and not stuff.check_pid(x_pid):
            del_service_shutdown_blocker(x)
            continue
        blockers[x] = x_blocker
    return blockers

def get_id():
    """ Get uniq ID depending on process type. """
    #global pid
    #global proc_thread_id
    #if proc_thread_id:
    #    return proc_thread_id
    proc_name = get_proc_name()
    thread_id = get_thread_id()
    proc_thread_id = f"{proc_name} ({os.getpid()}:{thread_id})"
    return proc_thread_id

def get_proc_type():
    """ Get process type. """
    proc_type = "thread"
    is_main_thread = isinstance(threading.current_thread(), threading._MainThread)
    if is_main_thread:
        proc_type = "process"
    return proc_type

_proc_name_cache = {}


def get_proc_name():
    """ Get process name.

    Cached per-PID reading of /proc/self/comm. That's a single tiny
    syscall vs psutil.Process() which opens several /proc files per
    call. Cache is keyed by PID so it gets invalidated after fork.
    setproctitle() updates /proc/self/comm, so the cache picks up renames
    on the first lookup in the renamed process.
    """
    pid = os.getpid()
    try:
        return _proc_name_cache[pid]
    except KeyError:
        pass
    try:
        with open("/proc/self/comm", "r") as f:
            proc_name = f.read().strip()
    except Exception:
        # Fallback to psutil if /proc is not available for some reason.
        try:
            proc = psutil.Process(pid)
            try:
                proc_name = proc.name()
            except Exception:
                proc_name = proc.name
        except Exception:
            proc_name = f"pid-{pid}"
    _proc_name_cache[pid] = proc_name
    return proc_name

def get_thread_id():
    """ Get current thread ID as string. """
    thread_id = str(threading.currentThread().ident)
    return thread_id

def get_thread_name():
    """ Get current thread name. """
    thread_name = threading.currentThread().getName()
    return thread_name

def signal_handler(_signal, frame):
    """ End this process on SIGTERM or on SIGINT.

    Both, because atfork(exit_on_signal=True) registers this for both.
    Acting on SIGTERM alone left this worse than no handler at all for
    SIGINT: without one the interpreter raises KeyboardInterrupt and
    the child ends, while this one swallowed the signal. So every child
    of a daemon that was started in the foreground survived the Ctrl+C
    that stopped the realm, and went on running with its parent gone --
    hostd's wait_for_news collected one orphan per run that way, each
    of them retrying a connection to a site nobody was listening on.

    What register_at_exit() collected does deliberately not run here.
    _hard_exit() runs it, this does not: the one thing in it that would
    have an effect is close_connections(), and that sends a quit, shuts
    the socket down and waits for the TLS close_notify of the peer --
    no timeout on that wait, which is the hang hard_exit exists to
    avoid, and a close with unread data in it costs data in both
    directions. The other two give back what the kernel gives back
    anyway (locking.cleanup closes fds) or belong to a tool whose parent
    dies with it (the mass login worker).

    So anything that has to survive a process being killed cannot rely
    on being told. It has to be built so that nobody needs to clean up:
    an flock, which the kernel gives back by itself, is how the pidfiles
    do it (lib/pidfile.py).
    """
    from otpme.lib import config
    if _signal not in (signal.SIGTERM, signal.SIGINT):
        return
    # Get logger.
    logger = config.logger
    log_msg = _("Received {signal_name}.", log=True)[1]
    log_msg = log_msg.format(signal_name=signal.Signals(_signal).name)
    logger.info(log_msg)
    os._exit(0)

def atfork(keep_locks=False, quiet=True, ignore_thread=False,
    exit_on_signal=False, signal_method=None):
    """ Do multiprocessing stuff. """
    from otpme.lib import log
    from otpme.lib import config
    from otpme.lib import backend
    from otpme.lib import locking
    from otpme.lib import connections
    global pid
    #global proc_thread_id
    global atfork_methods
    global message_queues
    global posix_semaphores
    #proc_thread_id = None
    pid = os.getpid()
    if not ignore_thread:
        proc_type = get_proc_type()
        if proc_type != "process":
            msg = _("Cannot run this method from within a thread.")
            raise OTPmeException(msg)
    # Make sure we use new DB connections. config.session may have been
    # set by the parent with a checked-out connection still bound to the
    # parent's psycopg2 socket -- using it in the child would interleave
    # protocol bytes with the parent and PG kills the connection. Drop
    # the reference; transaction.handle_transaction will lazily obtain a
    # fresh session on next use.
    config.session = None
    backend.atfork()
    _index = config.get_index_module()
    _index.atfork()
    # Set signal handler to handle process exit on signal.
    if exit_on_signal:
        if signal_method is None:
            signal_method = signal_handler
        signal.signal(signal.SIGTERM, signal_method)
        signal.signal(signal.SIGINT, signal_method)
    # Clear log locks etc.
    log.atfork()
    # Get logger.
    logger = config.logger
    if config.debug_level("forking") > 0:
        log_msg = _("Process forked: {pid}", log=True)[1]
        log_msg = log_msg.format(pid=pid)
        logger.debug(log_msg)
    # Make sure we do not handle locks of parent process.
    if not keep_locks:
        locking.atfork()
    # Make sure we do not use connections of parent process.
    connections.atfork()
    # Clear messages queues from parent process.
    message_queues = []
    # Clear semaphores from parent process.
    posix_semaphores.clear()
    # Run atfork methods.
    for method in atfork_methods:
        method()

def cleanup(ignore_thread=False, keep_queues=False):
    """ Do a clean process exit. """
    from otpme.lib import config
    from otpme.lib import backend
    from otpme.lib import locking
    from otpme.lib import connections
    global message_queues
    global cleanup_methods
    global posix_semaphores

    if not ignore_thread:
        proc_type = get_proc_type()
        if proc_type != "process":
            msg = _("Cannot run this method from within a thread.")
            raise OTPmeException(msg)
    # Get logger.
    logger = config.logger
    # Get ID.
    pid = os.getpid()
    _index = config.get_index_module()
    try:
        _index.cleanup()
    except Exception as e:
        log_msg = _("Index cleanup failed: {pid}: {e}", log=True)[1]
        log_msg = log_msg.format(pid=pid, e=e)
        logger.critical(log_msg)
    try:
        connections.cleanup()
    except Exception as e:
        log_msg = _("Connection cleanup failed: {pid}: {e}", log=True)[1]
        log_msg = log_msg.format(pid=pid, e=e)
        logger.critical(log_msg)
    try:
        locking.cleanup()
    except Exception as e:
        log_msg = _("Lock cleanup failed: {pid}: {e}", log=True)[1]
        log_msg = log_msg.format(pid=pid, e=e)
        logger.critical(log_msg)
    try:
        backend.cleanup()
    except Exception as e:
        log_msg = _("Backend cleanup failed: {pid}: {e}", log=True)[1]
        log_msg = log_msg.format(pid=pid, e=e)
        logger.critical(log_msg)
        config.raise_exception()
    for x in cluster_read_locks:
        x_lock = cluster_read_locks[x]
        x_lock.release_lock(force=True)
    for x in cluster_write_locks:
        x_lock = cluster_write_locks[x]
        x_lock.release_lock(force=True)
    if not keep_queues:
        for x in list(message_queues):
            try:
                x.close()
            except posix_ipc.PermissionsError:
                pass
            except posix_ipc.ExistentialError:
                pass
            try:
                x.unlink()
            except posix_ipc.ExistentialError:
                pass
            except posix_ipc.PermissionsError:
                pass
            message_queues.remove(x)
    for sem_name in dict(posix_semaphores):
        sem = posix_semaphores[sem_name]
        try:
            sem.close()
        except posix_ipc.ExistentialError:
            pass
        except posix_ipc.PermissionsError:
            pass
        try:
            sem.unlink()
        except posix_ipc.ExistentialError:
            pass
        except posix_ipc.PermissionsError:
            pass
        posix_semaphores.pop(sem_name)
    if config.audit_logger:
        for x in config.audit_logger.handlers:
            x.close()
    if config.session:
        config.session.close()
    # Run cleanup methods.
    for method in cleanup_methods:
        method()

def get_bool(name, default=False, random_name=True, init=True):
    class SharedBool(object):
        def __init__(self, name, default=False, random_name=True, init=True):
            self.size = 1
            if random_name:
                random_string = stuff.gen_secret(32)
                name = f"{name}-{random_string}"
            self.name = name
            self.shmem = None
            self._value = None
            self.default_value = default
            if init:
                self.init()
        def init(self):
            shmem_name = f"/{self.name}"
            self.shmem = posix_ipc.SharedMemory(shmem_name,
                                            posix_ipc.O_CREAT,
                                            size=self.size)
            self._value = mmap.mmap(self.shmem.fd, self.size)
            self.value = self.default_value
        @property
        def value(self):
            if self._value[0] == 0:
                return False
            return True
        @value.setter
        def value(self, new_val):
            try:
                self._value[0] = new_val
            except ValueError:
                pass
        def close(self):
            try:
                if self._value:
                    self._value.close()
            except ValueError:
                pass
            if self.shmem:
                self.shmem.close_fd()
                try:
                    self.shmem.unlink()
                except posix_ipc.ExistentialError:
                    pass
    shared_bool = SharedBool(name=name,
                        default=default,
                        random_name=random_name,
                        init=init)
    return shared_bool

def get_shm_string(name, size=1024, value=None):
    class SharedString(object):
        def __init__(self, name, size=1024, value=None):
            self.name = name
            shmem_name = f"/{self.name}"
            self.shmem = posix_ipc.SharedMemory(shmem_name,
                                            posix_ipc.O_CREAT,
                                            size=size)
            self._value = mmap.mmap(self.shmem.fd, size)
            if value is not None:
                self.value = value
        @property
        def value(self):
            null_byte_index = self._value.find(b'\0')
            value = self._value[:null_byte_index]
            value = value.decode()
            return value
        @value.setter
        def value(self, new_val):
            new_val = new_val.encode()
            new_val_len = len(new_val)
            if new_val_len + 1 > len(self._value):
                msg = f"SharedString value too long ({new_val_len} bytes, max {len(self._value) - 1})"
                raise ValueError(msg)
            self._value[:new_val_len+1] = new_val + b'\0'
        def close(self):
            self._value.close()
            self.shmem.close_fd()
        def unlink(self):
            try:
                self.shmem.unlink()
            except posix_ipc.ExistentialError:
                pass
    shared_string = SharedString(name, value=value, size=size)
    return shared_string

def get_dict(name=None, clear=False, **kwargs):
    from otpme.lib import config
    global manager
    if manager is not None:
        return manager.dict()
    if name is None:
        name = stuff.gen_uuid()
    _cache = config.get_cache_module()
    pool = _cache.get_pool()
    shared_dict = _cache.get_dict(name, pool=pool, clear=clear, **kwargs)
    return shared_dict

def get_list(name=None, clear=False, **kwargs):
    from otpme.lib import config
    global manager
    if manager is not None:
        return manager.list()
    if name is None:
        name = stuff.gen_uuid()
    _cache = config.get_cache_module()
    pool = _cache.get_pool()
    shared_list = _cache.get_list(name, pool=pool, clear=clear, **kwargs)
    return shared_list

def create_shared_objects():
    """ Set shared objects. """
    from otpme.lib import config
    global shared_objects
    _cache = config.get_cache_module()
    pool = _cache.get_pool()
    for o_name in shared_objects:
        o_type = shared_objects[o_name]['type']
        o_clear = shared_objects[o_name]['clear']
        o_locking = shared_objects[o_name]['locking']
        o_pickle = shared_objects[o_name]['pickle']
        # Get module.
        module = sys.modules[MODULE_PATH]
        current_o = getattr(module, o_name)
        if o_type == "dict":
            try:
                shared_o = _cache.get_dict(name=o_name,
                                        pool=pool,
                                        clear=o_clear,
                                        locking=o_locking,
                                        pickle=o_pickle)
            except Exception as e:
                msg = _("Failed to get shared dict: {o_name}: {e}")
                msg = msg.format(o_name=o_name, e=e)
                print(msg)
                raise
            for key in current_o:
                val = current_o[key]
                shared_o[key] = val
        elif o_type == "list":
            try:
                shared_o = _cache.get_list(name=o_name,
                                        pool=pool,
                                        clear=o_clear,
                                        locking=o_locking,
                                        pickle=o_pickle)
            except Exception as e:
                msg = _("Failed to get shared dict: {o_name}: {e}")
                msg = msg.format(o_name=o_name, e=e)
                print(msg)
                raise
            for x in current_o:
                shared_o.append(x)
        setattr(module, o_name, shared_o)

def mgr_init():
    """ Make multiprocessing manager ignore signals """
    # http://jtushman.github.io/blog/2014/01/14/python-|-multiprocessing-and-interrupts/
    signal.signal(signal.SIGINT, signal.SIG_IGN)

def drop_privileges(user=None, group=None, groups=None):
    """ Drop privileges. """
    from otpme.lib import config
    # Get logger.
    logger = config.logger
    # Check if we are already the given user/group.
    if user == config.system_user():
        user = None
    if group == config.system_group():
        group = None
    # Remove group privileges.
    if user or group:
        os.setgroups([])

    group_ids = []
    # Get group IDs.
    if groups:
        for g in groups:
            try:
                x = grp.getgrnam(g).gr_gid
            except Exception as e:
                msg = _("Failed to resolve group: {g}")
                msg = msg.format(g=g)
                raise OTPmeException(msg) from e
            group_ids.append(x)
        os.setgroups(group_ids)

    # Drop group privileges.
    if group:
        try:
            gid = grp.getgrnam(group).gr_gid
            os.setgid(gid)
        except Exception as e:
            msg = _("Failed to drop privileges (group)")
            raise OTPmeException(msg) from e
        if config.debug_level("forking") > 0:
            log_msg = _("Changed group to: {group}", log=True)[1]
            log_msg = log_msg.format(group=group)
            logger.debug(log_msg)

    # Drop user privileges.
    if user:
        try:
            uid = pwd.getpwnam(user).pw_uid
            os.setuid(uid)
        except Exception as e:
            msg = _("Failed to drop privileges (group)")
            raise OTPmeException(msg) from e
        if config.debug_level("forking") > 0:
            log_msg = _("Changed user to: {user}", log=True)[1]
            log_msg = log_msg.format(user=user)
            logger.debug(log_msg)
        # Change to users home directory to prevent any chdir() problems.
        user_home_dir = os.path.expanduser(f"~{user}")
        if os.path.exists(user_home_dir):
            try:
                os.chdir(user_home_dir)
            except Exception as e:
                msg = _("Failed to change cwd: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e

def _hard_exit(status):
    """ Leave the process without letting the interpreter shut down.

    Runs what was registered with register_at_exit() first -- a child
    that walks off with a lock is worse than one that lingers. Reverse
    order, like atexit itself: what was set up last is taken down
    first.

    Only our own exit methods run, not the whole atexit chain. Running
    that would take atexit._run_exitfuncs(), which is private, and it
    would also run logging.shutdown(): that closes the RELP handler, to
    the same syslog server that is not answering, which is the wait we
    are getting out of here. A child hanging in the normal shutdown
    reaches none of this anyway -- threading._shutdown() runs before
    the atexit callbacks -- so leaving this way gives back more than
    the old way did, not less.
    """
    for exit_method in reversed(exit_methods):
        try:
            exit_method()
        except Exception:
            traceback.print_exc()
            sys.stderr.flush()
    os._exit(status)

def start_process(name, target, target_args=None,
    target_kwargs=None, daemon=False,
    start=True, join=False, close=False,
    new_process_group=False, hard_exit=False):
    """ Start new process.

    hard_exit: leave the child with os._exit() once the target is done,
    instead of returning and letting the interpreter shut itself down.
    That shutdown joins every thread concurrent.futures knows about,
    and relppy runs its RELP sender and acker in such pools
    (client.py:48). A child that logged once therefore has to get its
    RELP sender to finish before it may end -- with a syslog server
    that is slow or gone, the join never returns and the child stays
    alive for good. Threads the child inherited are not the problem:
    the interpreter stops those itself at fork time. It is the ones the
    child started that hold it.

    Use this on children that end by themselves. The ones that only end
    on a signal already leave through the SIGTERM handler above, which
    does the same thing.

    One thing the child has to take care of itself: a
    multiprocessing.Queue it writes to. Those hand their items to a
    feeder thread, which normally gets flushed on the way out, and
    os._exit() does not wait for it. Close and join such a queue before
    ending -- register_at_exit() is the place for it. Our own
    MessageQueue (posix) writes straight through and needs nothing.

    Connections and locks are given back on the way out, see
    _hard_exit() above.
    """
    # Wrapper to set new process group and/or to leave without running
    # the interpreter shutdown.
    def _target_wrapper(target, target_args, target_kwargs):
        if new_process_group:
            os.setpgrp()
        try:
            if target_args and target_kwargs:
                result = target(*target_args, **target_kwargs)
            elif target_args:
                result = target(*target_args)
            elif target_kwargs:
                result = target(**target_kwargs)
            else:
                result = target()
        except SystemExit as e:
            if not hard_exit:
                raise
            # Keep the status the child asked for: callers do look at it
            # (hostd checks sync_child.exitcode, backupd's failure path
            # exits 1). sys.exit() with no argument means 0, with a
            # string it means 1 and the string goes to stderr.
            exit_status = e.code
            if exit_status is None:
                exit_status = 0
            elif not isinstance(exit_status, int):
                sys.stderr.write(f"{exit_status}\n")
                sys.stderr.flush()
                exit_status = 1
            _hard_exit(exit_status)
        except Exception:
            if not hard_exit:
                raise
            # Nobody sees a traceback after os._exit(), so write it now.
            traceback.print_exc()
            sys.stderr.flush()
            _hard_exit(1)
        if hard_exit:
            _hard_exit(0)
        return result

    proc_kwargs = {}
    if new_process_group or hard_exit:
        proc_kwargs['args'] = (target, target_args, target_kwargs)
        actual_target = _target_wrapper
    else:
        if target_args:
            proc_kwargs['args'] = target_args
        if target_kwargs:
            proc_kwargs['kwargs'] = target_kwargs
        actual_target = target

    new_proc = multiprocessing.Process(name=name,
                                    target=actual_target,
                                    **proc_kwargs)
    if daemon:
        new_proc.daemon = daemon
    if start:
        # Start process.
        new_proc.start()
        # Start daemon thread to join process on exit.
        if join or close:
            def join_and_close(proc):
                if join:
                    proc.join()
                if close:
                    proc.close()
            start_thread(name=name, target=join_and_close,
                        target_args=(new_proc,), daemon=True)
    return new_proc

def start_thread(name, target, target_args=None,
    target_kwargs=None, daemon=False, start=True):
    """ Start new process. """
    thread_kwargs = {}
    if target_args:
        thread_kwargs['args'] = target_args
    if target_kwargs:
        thread_kwargs['kwargs'] = target_kwargs

    new_thread = threading.Thread(name=name, target=target, **thread_kwargs)
    if daemon:
        new_thread.setDaemon(True)
    if start:
        new_thread.start()
    return new_thread

class OTPmeSyncManager(SyncManager):
    """ Wrapper class to change user and set proctitle. """
    def __init__(self, *args, **kwargs):
        try:
            OTPmeSyncManager._otpme_proc_title = kwargs.pop('_otpme_proc_title')
        except Exception:
            OTPmeSyncManager._otpme_user = None
        try:
            OTPmeSyncManager._otpme_user = kwargs.pop('_otpme_user')
        except Exception:
            OTPmeSyncManager._otpme_user = None
        try:
            OTPmeSyncManager._otpme_group = kwargs.pop('_otpme_group')
        except Exception:
            OTPmeSyncManager._otpme_group = None
        super().__init__(*args, **kwargs)

    @classmethod
    def _run_server(cls, *args, **kwargs):
        from otpme.lib import config
        pid = os.getpid()
        logger = config.logger
        log_msg = _("Starting multiprocessing manager: {pid}", log=True)[1]
        log_msg = log_msg.format(pid=pid)
        logger.debug(log_msg)
        # Set process title..
        if cls._otpme_proc_title:
            setproctitle.setproctitle(cls._otpme_proc_title)
        # Drop privileges.
        drop_privileges(cls._otpme_user, cls._otpme_group)
        super()._run_server(*args, **kwargs)

def get_sync_manager(name, proc_title=None, user=None, group=None):
    """
    Make sure multiprocessing.SyncManager() uses
    a proper socket directory.
    """
    from otpme.lib import config
    if not proc_title:
        proc_title = "multiprocessing manager"
        if name:
            proc_title = f"{name} ({proc_title})"
    # Gen uniq socket path. Keep the suffix short — AF_UNIX paths
    # are capped at 108 bytes on Linux (sockaddr_un.sun_path), so
    # /var/run/otpme/sockets/manager/<name>-<id> can blow that limit
    # quickly. 8 bytes / 16 hex chars is plenty to avoid collisions
    # (FS permissions are what protects the socket, not path
    # obscurity).
    socket_id = stuff.gen_secret(len=8)
    socket_dir = config.sockets_dir + "/manager"
    socket_path = socket_dir + "/" + name + "-" + socket_id
    if not os.path.exists(socket_dir):
        filetools.create_dir(path=socket_dir,
                            user=user,
                            group=group,
                            mode=0o1777)
    socket_path = socket_path.replace(" ", "_")
    # Create manager instance.
    sync_manager = OTPmeSyncManager(address=socket_path,
                                    _otpme_proc_title=proc_title,
                                    _otpme_user=user,
                                    _otpme_group=group)
    sync_manager.start(mgr_init)
    # Set socket permissions.
    filetools.set_fs_permissions(path=socket_path,
                                mode=0o600,
                                recursive=False)
    if user or group:
        # Set socket directory ownership.
        filetools.set_fs_ownership(path=socket_path,
                                    user=user,
                                    group=group,
                                    recursive=False)
    return sync_manager


class Event(object):
    def __init__(self, event_name=None):
        if event_name is None:
            event_name = f"/{stuff.gen_uuid()}"
        self.name = event_name
        self._semaphore = None

    def __str__(self):
        return self.name

    def open_semaphore(self):
        global posix_semaphores
        semaphore = posix_ipc.Semaphore(name=self.name,
                                        flags=posix_ipc.O_CREAT,
                                        mode=0o660)
        sem_path = f"/dev/shm/sem.{self.name.lstrip('/')}"
        uid = pwd.getpwnam(config.user).pw_uid
        gid = grp.getgrnam(config.group).gr_gid
        try:
            os.chown(sem_path, uid, gid)
        except FileNotFoundError:
            pass
        except PermissionError:
            pass
        if semaphore.name not in posix_semaphores:
            posix_semaphores[semaphore.name] = semaphore
        return semaphore

    def open(self):
        self._semaphore = self.open_semaphore()

    def wait(self, timeout=None):
        if not self._semaphore:
            self.open()
        try:
            self._semaphore.acquire(timeout=timeout)
        except posix_ipc.BusyError as err:
            raise TimeoutReached() from err
        except posix_ipc.SignalError:
            pass
        self.close()

    def set(self):
        if not self._semaphore:
            self.open()
        self._semaphore.release()
        self.close()

    def close(self):
        if self._semaphore is None:
            return
        self._semaphore.close()
        self._semaphore = None

    def unlink(self):
        global posix_semaphores
        if self._semaphore is None:
            self.open()
        try:
            self._semaphore.unlink()
        except posix_ipc.ExistentialError:
            pass
        except posix_ipc.PermissionsError:
            pass
        try:
            self._semaphore.close()
        except posix_ipc.ExistentialError:
            pass
        except posix_ipc.PermissionsError:
            pass
        try:
            posix_semaphores.pop(self._semaphore.name)
        except KeyError:
            pass
        self._semaphore = None

class MessageQueue(object):
    def __init__(self, name, identifier=None, max_message_size=None):
        from otpme.lib import config
        if identifier is None:
            identifier = stuff.gen_uuid()
        self.identifier = identifier
        self._queue = None
        self.queue_name = f"/otpme-ipc-{name}"
        if self.identifier:
            self.queue_name = f"/otpme-ipc-{self.identifier}-{name}"
        self.logger = config.logger
        if max_message_size is None:
            max_message_size = config.posix_msgsize_max
        self.max_message_size = max_message_size

    @property
    def queue(self):
        if self._queue is None:
            try:
                queue = posix_ipc.MessageQueue(self.queue_name,
                                            flags=posix_ipc.O_CREAT,
                                            max_message_size=self.max_message_size)
            except posix_ipc.PermissionsError as e:
                log_msg = _("Failed to open posix message queue: {queue_name}: {e}", log=True)[1]
                log_msg = log_msg.format(queue_name=self.queue_name, e=e)
                self.logger.critical(log_msg)
                raise
            except OSError as e:
                log_msg = _("Failed to open posix message queue: {queue_name}: {e}", log=True)[1]
                log_msg = log_msg.format(queue_name=self.queue_name, e=e)
                self.logger.critical(log_msg)
                raise
            queue_path = f"/dev/mqueue{self.queue_name}"
            uid = pwd.getpwnam(config.user).pw_uid
            gid = grp.getgrnam(config.group).gr_gid
            try:
                os.chown(queue_path, uid, gid)
            except FileNotFoundError:
                pass
            except PermissionError:
                pass
            self._queue = queue
        return self._queue

    def send(self, message, timeout=None, raise_timeout=False):
        """ Send a message. Uses a 4-byte big-endian length prefix packed
        in front of the JSON-encoded payload — same framing style as
        otpme.lib.socket.send_recv1. If the resulting (header+payload)
        fits into one POSIX message the whole thing is delivered as a
        single send; otherwise we fall back to chunking and hold an
        external lock so chunks from concurrent senders don't interleave.

        A message that does not fit into a full queue within <timeout>
        is dropped, unless <raise_timeout> is set: then TimeoutReached
        is raised and nothing was sent, so the caller can try again.
        """
        data = json.dumps(message).encode("utf-8")
        header = struct.pack(">I", len(data))
        payload = header + data
        # Fast path: everything fits into one POSIX message.
        if len(payload) <= self.max_message_size:
            self.raw_send(payload, timeout=timeout,
                        raise_timeout=raise_timeout)
            return
        # Slow path: must chunk. Hold the external lock so chunks from
        # different senders don't interleave on the queue.
        from otpme.lib import locking
        lock = locking.acquire_lock(lock_type=LOCK_TYPE,
                                    lock_id=self.queue_name)
        try:
            for i in range(0, len(payload), self.max_message_size):
                chunk = payload[i:i + self.max_message_size]
                chunk_timeout = timeout
                if raise_timeout and i > 0:
                    # Half a message cannot be taken back. Only the
                    # first chunk may time out, the rest is waited for.
                    chunk_timeout = None
                self.raw_send(chunk, timeout=chunk_timeout,
                            raise_timeout=(raise_timeout and i == 0))
        finally:
            lock.release_lock()

    def recv(self, timeout=None):
        """ Receive a message sent via send(). Reads the 4-byte length
        prefix from the first message and then whatever additional chunks
        are needed to complete the payload. """
        first = self.raw_recv(timeout=timeout)
        if first is None:
            if timeout is not None:
                msg = _("Queue timeout reached: {queue}")
                msg = msg.format(queue=self.queue)
                raise TimeoutReached(msg)
            return
        if len(first) < 4:
            msg = _("Short read from queue: {n} bytes")
            msg = msg.format(n=len(first))
            raise OTPmeException(msg)
        data_len = struct.unpack(">I", first[:4])[0]
        received = first[4:]
        # Receive additional chunks if the payload spans multiple messages.
        while len(received) < data_len:
            chunk = self.raw_recv(timeout=timeout)
            if chunk is None:
                msg = _("Timeout while receiving message chunks.")
                raise OTPmeException(msg)
            if not chunk:
                msg = _("Broken connection while receiving data.")
                raise OTPmeException(msg)
            received += chunk
        try:
            return json.loads(received.decode("utf-8"))
        except Exception as e:
            msg = _("Failed to decode received data: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

    def raw_send(self, data, timeout=None, raise_timeout=False):
        try:
            self.queue.send(data, timeout=timeout)
        except posix_ipc.BusyError as err:
            if raise_timeout:
                msg = _("Queue timeout reached: {queue}")
                msg = msg.format(queue=self.queue)
                raise TimeoutReached(msg) from err
        except posix_ipc.ExistentialError as err:
            msg = _("Queue closed.")
            raise QueueClosed(msg) from err
        except posix_ipc.SignalError as err:
            msg = _("Exiting on signal.")
            raise ExitOnSignal(msg) from err

    def raw_recv(self, timeout=None):
        try:
            (data, prio) = self.queue.receive(timeout=timeout)
        except posix_ipc.BusyError:
            data = None
        except posix_ipc.ExistentialError as err:
            msg = _("Queue closed.")
            raise QueueClosed(msg) from err
        except posix_ipc.SignalError as err:
            msg = _("Exiting on signal.")
            raise ExitOnSignal(msg) from err
        return data

    def close(self):
        if self._queue is None:
            return
        try:
            self._queue.close()
        except posix_ipc.ExistentialError:
            pass

    def unlink(self):
        global message_queues
        if self._queue is None:
            return
        try:
            self._queue.unlink()
        except posix_ipc.ExistentialError:
            pass
        try:
            message_queues.remove(self._queue)
        except Exception:
            pass

class InterProcessQueue(object):
    """ Manage interprocess communication. """
    def __init__(self, identifier=None):
        self.queues = {}
        self.message_queue = {}
        self.identifier = identifier
        if identifier is None:
            self.identifier = stuff.gen_uuid()

    def get_handler(self, name=None):
        """ Get communication handler. """
        if name is None:
            name = stuff.gen_uuid()
        class CommunicationHandler(object):
            def __init__(own, name):
                own.name = name
            def send(own, recipient, command, **kwargs):
                return self.send(own.name, recipient, command, **kwargs)
            def recv(own, timeout=None, **kwargs):
                return self.recv(own.name, timeout=timeout, **kwargs)
            def get_child(own, name=None):
                if name is None:
                    name = stuff.gen_uuid()
                return self.get_handler(name)
            def close(own):
                queue = self.get_queue(own.name, pop=False)
                if queue is None:
                    return
                try:
                    queue.close()
                except posix_ipc.PermissionsError:
                    pass
            def unlink(own):
                queue = self.get_queue(own.name, pop=True)
                if queue is None:
                    return
                try:
                    queue.unlink()
                except posix_ipc.PermissionsError:
                    pass
        self.get_queue(name, autoclean=False)
        comm_handler = CommunicationHandler(name)
        return comm_handler

    def get_queue(self, name, pop=False, autoclean=True):
        """ Get queue for the given member. """
        global message_queues
        if pop:
            try:
                queue = self.queues[name].pop("queue")
            except Exception:
                queue = MessageQueue(name, identifier=self.identifier)
            return queue
        try:
            queue = self.queues[name]['queue']
        except Exception:
            self.queues[name] = {}
            queue = MessageQueue(name, identifier=self.identifier)
            self.queues[name]['queue'] = queue
        if autoclean:
            if queue not in message_queues:
                message_queues.append(queue)
        return queue

    def build_message(self, sender, command, data=None):
        message = {
                'sender'    : sender,
                'command'   : command,
                'data'      : data,
                }
        return message

    def decode_message(self, message):
        # Get sender.
        try:
            sender = message['sender']
        except Exception:
            msg = _("Receive invalid message: Sender missing")
            raise OTPmeException(msg) from None
        # Get command.
        try:
            command = message['command']
        except Exception:
            msg = _("Receive invalid message: Command missing")
            raise OTPmeException(msg) from None
        # Get data.
        try:
            data = message['data']
            message = message['command']
        except Exception:
            pass
        return sender, command, data

    def queue_message(self, recipient, sender, command, data=None):
        """ Queue messages. """
        try:
            recipient_queue = self.message_queue[recipient]
        except Exception:
            recipient_queue = {}
        try:
            sender_messages = recipient_queue[sender]
        except Exception:
            sender_messages = []
        sender_messages.append((sender, command, data))
        recipient_queue[sender] = sender_messages
        self.message_queue[recipient] = recipient_queue

    def get_queued_message(self, recipient, sender=None):
        """ Get queued message. """
        try:
            recipient_queue = self.message_queue[recipient]
        except Exception:
            return
        if sender is None:
            # The first one that has something. It used to be the first key
            # there is, and an empty list under it ended the search: nothing
            # came back although another sender had something waiting.
            for x_sender in list(recipient_queue):
                if recipient_queue[x_sender]:
                    sender = x_sender
                    break
            else:
                return
        try:
            sender_messages = recipient_queue[sender]
        except Exception:
            return
        # The oldest first. pop() took the newest, and that starved the
        # rest: controld put a reload back while it waited 15 seconds
        # for a daemon that did not come up, then a keepalive, and took
        # the keepalive. That started the daemon over and waited again,
        # the next keepalive came in on top, and the reload was never
        # read for as long as the daemon kept failing.
        try:
            sender, command, data = sender_messages.pop(0)
        except Exception:
            return
        # An empty list is taken out instead of being put back: it was
        # popped and then written again one line later, so the sender kept
        # a bucket with nothing in it, and the search above stopped there.
        if sender_messages:
            recipient_queue[sender] = sender_messages
        else:
            recipient_queue.pop(sender, None)
        self.message_queue[recipient] = recipient_queue
        return sender, command, data

    def send(self, sender, recipient, command,
        data=None, timeout=None, autoclose=False):
        """ Send message. """
        # Build message.
        message = self.build_message(sender=sender, command=command, data=data)
        # Get queue.
        try:
            queue = self.get_queue(recipient, pop=autoclose, autoclean=False)
        except Exception:
            msg = _("Unknown recipient: {recipient}")
            msg = msg.format(recipient=recipient)
            raise OTPmeException(msg) from None
        # Send message.
        try:
            queue.send(message, timeout=timeout)
        except ExitOnSignal:
            pass
        finally:
            if autoclose:
                queue.close()

    def recv(self, recipient, sender=None, command=None, timeout=None):
        """ Receive message.

        command: wait for this one and leave anything else where it is. A
        list where more than one answer will do.

        Without it this hands over the next message from that sender,
        whatever it says -- and a caller that is waiting for an answer takes
        a message somebody sent unasked for a wrong answer, and swallows it
        on the way. A daemon does send things unasked: clusterd passes on a
        reload a peer asked for, idled and ssod say "reload_done", hostd
        says "ready".

        What does not match goes back the way a message from another sender
        already does, with its own sender, so whoever it was meant for still
        gets it.
        """
        if command is not None:
            if isinstance(command, str):
                command = [command]
        # Try to get queued message. The sender is checked in there: the
        # queue is kept per sender, see queue_message(). Not assigned to
        # <sender>, which the loop below still needs.
        try:
            x_sender, x_command, x_data = self.get_queued_message(recipient,
                                                                sender)
        except Exception:
            pass
        else:
            if command is None or x_command in command:
                return x_sender, x_command, x_data
            self.queue_message(recipient, x_sender, x_command, x_data)
        # The timeout is for the message we are waiting for, not for
        # each try. A message that is not ours goes back into the queue
        # and we ask again, and without a deadline that wait would start
        # over every time -- a caller that asked for a second would wait
        # as long as anybody keeps sending.
        deadline = None
        if timeout is not None:
            deadline = time.monotonic() + timeout
        while True:
            # Get queue.
            queue = self.get_queue(recipient)
            if deadline is None:
                time_left = None
            else:
                time_left = max(deadline - time.monotonic(), 0)
            # Try to get message from queue.
            message = queue.recv(timeout=time_left)
            # Decode message.
            try:
                _sender, _command, data = self.decode_message(message)
            except Exception as e:
                msg = _("Failed to decode message: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e
            # Check if message is from requested sender.
            sender_ok = False
            if sender is None:
                sender_ok = True
            if _sender == sender:
                sender_ok = True
            if sender_ok:
                if command is None or _command in command:
                    return _sender, _command, data
            # Queue message we are not waiting for.
            self.queue_message(recipient, _sender, _command, data)

    def close(self):
        for x in self.queues:
            try:
                queue = self.queues[x]['queue']
            except Exception:
                continue
            try:
                queue.close()
            except posix_ipc.PermissionsError:
                pass

    def unlink(self):
        for x in self.queues:
            try:
                queue = self.queues[x]['queue']
            except Exception:
                continue
            try:
                queue.unlink()
            except posix_ipc.PermissionsError:
                pass

class SharedDict(dict):
    """ A simple shared dict class to be used by e.g. redis. """
    def __init__(self, name):
        self.name = name
        # Data store for fake shared dicts.
        self._dict = {}
        self.dict_data_key = "dict_data"
        self.dict_expire_key = "dict_key_expire"

    def get_key_id(self, key):
        key = f"{self.name}.{self.dict_data_key}.{key}"
        return key

    def get_key_expire_id(self, key):
        expire_key = f"{self.name}.{self.dict_expire_key}.{key}"
        return expire_key

    def __setitem__(self, key, item):
        self.add(key, item)

    def __getitem__(self, key):
        return self.get(key)

    def __len__(self):
        x = self.dict()
        return len(x)

    def __delitem__(self, key):
        self.delete(key)

    def copy(self):
        x = self.dict()
        dict_copy = x.copy()
        if dict_copy is None:
            dict_copy = {}
        return dict_copy

    def has_key(self, k):
        keys = list(self)
        return k in keys

    #def update(self, *args, **kwargs):
    #    return self._dict.update(*args, **kwargs)

    def dict(self):
        items = self.items()
        _dict = {}
        for x in items:
            key = x[0]
            value = x[1]
            _dict[key] = value
        return _dict

    def pop(self, *args):
        return self.delete(*args)

    def __contains__(self, key):
        # Using self.get() instead of self.keys() is faster!
        try:
            self.get(key)
        except KeyError:
            return False
        return True

    def __iter__(self):
        x = self.dict()
        return iter(x)

    def __str__(self):
        x = self.dict()
        return x.__str__()

    def keys(self):
        keys = self._dict.keys()
        return keys

    # Our data lives in self._dict, not in the dict we inherit from,
    # because add() puts it there. Without these two the inherited ones
    # would look at the empty dict underneath us and report that we hold
    # nothing -- and dict() would answer every caller with {}, which for
    # something like a cache invalidation is the most dangerous wrong
    # answer there is.
    def items(self):
        items = self._dict.items()
        return items

    def values(self):
        values = self._dict.values()
        return values

    def get_multi(self, keys):
        """ Get many keys at once. Missing ones are left out. """
        result = {}
        for x_key in keys:
            try:
                result[x_key] = self._dict[x_key]
            except KeyError:
                continue
        return result

    def add(self, key, value, **kwargs):
        self._dict[key] = value

    def get(self, key):
        value = self._dict[key]
        return value

    def delete(self, key):
        value = self._dict.pop(key)
        return value

class SharedList(list):
    """ A simple shared list class to be used by e.g. redis. """
    def __init__(self, name):
        self.name = name
        # Data store for fake shared lists.
        self._list = []

    #def __setitem__(self, i, val):
    #    self.insert(i, val)

    def __getitem__(self, i):
        val = self.list[i]
        return val

    #def __repr__(self):
    #   x = self.list
    #    return repr(x)

    def __len__(self):
        x = self.list
        return len(x)

    #def __delitem__(self, i):
    #    self.remove(i)

    def pop(self, *args):
        return self.delete(*args)

    def __contains__(self, val):
        return val in self.list

    def __iter__(self):
        x = self.list
        return iter(x)

    def __str__(self):
        x = self.list
        return x.__str__()

    @property
    def list(self):
        return self._list

    @list.setter
    def list(self, _list):
        self._list = _list

    def clear(self):
        self._list = []

    def insert(self, i, value):
        _list = self.list
        _list.insert(i, value)
        self.list = _list

    def append(self, value):
        _list = self.list
        _list.insert(len(self.list), value)
        self.list = _list

    def remove(self, value):
        _list = self.list
        _list.remove(value)
        self.list = _list

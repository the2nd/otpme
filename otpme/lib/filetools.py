# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import stat
import time
import errno
import fcntl
import pprint
import shutil
from pathlib import Path
from functools import wraps
from collections import OrderedDict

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

from otpme.lib.incremental_objects import incremental_update

from otpme.lib.exceptions import *

FILE_LOCK_TYPE = "file"
# What create_file() writes before it takes the place of a file, see
# get_replace_path().
REPLACE_SUFFIX = ".otpme-tmp"
# Where the access ACL of a file is kept.
POSIX_ACL_XATTR = "system.posix_acl_access"
# How many increment IDs an object file keeps, see trim_increment_ids().
MAX_INCREMENT_IDS = 500

REGISTER_BEFORE = []
REGISTER_AFTER = ["otpme.lib.encoding.base"]

def register():
    """ Register stuff. """
    from otpme.lib.locking import register_lock_type
    register_lock_type(FILE_LOCK_TYPE, module=__file__)

class AtomicFile(object):
    def __init__(self, path, user=None, group=None,
        perms=0o600, mode="r+", flags=None, auto_open=True,
        create_missing=False, register=None, unregister=None):
        self.path = path
        self.user = user
        self.group = group
        self.mode = mode
        self.perms = perms
        self.flags = flags
        self.register_method = register
        self.unregister_method = unregister
        self.create_missing = create_missing
        if auto_open:
            self.open()

    def open(self):
        """ Open file. """
        if not self.create_missing:
            if self.mode.startswith("r"):
                if not os.path.exists(self.path):
                    msg = _("No such file or directory: {path}")
                    msg = msg.format(path=self.path)
                    raise FileNotFoundError(msg)
        old_umask = os.umask(0o000)
        try:
            if self.register_method:
                self.register_method(self)
            if self.mode.startswith("r"):
                if self.flags is None:
                    open_flags = os.O_CREAT | os.O_RDONLY
                else:
                    open_flags = self.flags
            if self.mode.startswith("w"):
                if self.flags is None:
                    open_flags = os.O_CREAT | os.O_RDWR
                else:
                    open_flags = self.flags
            self._fd = os.open(self.path, open_flags, self.perms)
            self.fd = os.fdopen(self._fd, self.mode)
            if self.user:
                try:
                    set_fs_ownership(path=self.path,
                                    user=self.user,
                                    group=self.group)
                except FileNotFoundError:
                    pass
        except FileNotFoundError:
            raise
        except FileExistsError:
            raise
        except Exception as e:
            msg = _("Failed to open file: {path}: {error}")
            msg = msg.format(path=self.path, error=e)
            raise OTPmeException(msg) from e
        finally:
            os.umask(old_umask)

    def __getattr__(self, name):
        """ Map to original attributes. """
        return getattr(self.fd, name)

    def close(self, *args, **kwargs):
        close_result = None
        if self.fd:
            close_result = self.fd.close(*args, **kwargs)
        elif self._fd:
            close_result = os.close(self._fd)
        if self.unregister_method:
            self.unregister_method(self)
        return close_result

    def unlink(self):
        """ Remove file. """
        try:
            os.remove(self.path)
        except Exception:
            pass

class AtomicFileLock(object):
    def __init__(self, path, user=None, group=None, perms=0o600,
        mode="r+", flags=None, read_lock=False, write_lock=False, auto_open=True,
        block=True, register=None, unregister=None):
        from otpme.lib import config
        self.fd = None
        self.path = path
        self.mode = mode
        self.user = user
        self.group = group
        self.perms = perms
        self.flags = flags
        self.register_method = register
        self.unregister_method = unregister
        self._method_flock = None
        if read_lock:
            self.acquire_lock(block=block)
        elif write_lock:
            self.acquire_lock(exclusive=True, block=block)
        elif auto_open:
            self.ensure_fd()
        self.logger = config.logger

    def __getattr__(self, name):
        """ Map to original attributes. """
        return getattr(self.fd, name)

    def get_fd(self):
        fd = AtomicFile(path=self.path,
                        user=self.user,
                        group=self.group,
                        mode=self.mode,
                        flags=self.flags,
                        create_missing=True,
                        register=self.register_method,
                        unregister=self.unregister_method)
        return fd

    def check_inode(self):
        """ Make sure our FD was not deleted.

        We only need to know whether the file backing our FD still has a
        directory entry somewhere. ``fstat`` returns ``st_nlink`` which is 0
        when the file has been unlinked while we keep it open, so a single
        syscall is sufficient and replaces the previous fstat+stat pair.
        """
        if not self.fd:
            return False
        try:
            st = os.fstat(self.fd.fileno())
        except Exception as e:
            if not self.fd.closed:
                msg = _("Failed to get inode: {fd}: {error}")
                msg = msg.format(fd=self.fd, error=e)
                raise OTPmeException(msg) from e
            return False
        return st.st_nlink > 0

    def ensure_fd(self):
        """ Make sure FD is not outdated (e.g. deleted). """
        while not self.check_inode():
            if self.fd:
                self.fd.close()
            self.fd = self.get_fd()

    def acquire_lock(self, exclusive=False, block=True, timeout=None,
        callback=None, log_wait_message=False, wait_message=None):
        from otpme.lib import config
        lock_status = self._acquire_lock_atomic(exclusive=exclusive, block=False)
        if lock_status:
            return lock_status
        if wait_message is not None:
            if log_wait_message:
                if config.debug_level("lock_waits") > 0:
                    self.logger.debug(wait_message)
            if callback:
                callback.send(wait_message)
        if timeout is None:
            result = self._acquire_lock_atomic(exclusive=exclusive, block=block)
            return result
        # A timeout on a flock, asked for until the time is up.
        #
        # It used to be carried by SIGALRM, and a signal is a main thread
        # affair: setting one anywhere else raises. So the timeout was
        # dropped in a thread, and a lock somebody else held became a
        # wait with no end -- in a reader that had asked for 0.01s and
        # was ready to go on without the lock. That is what
        # replay_transactions() does before reading an object, and it
        # deadlocked authd against a job that was waiting for the client
        # it had asked something: the job held the transaction, the auth
        # request waited for it, and the client waited for both. A worker
        # that serves its connections in threads (authd_worker_threads)
        # runs every one of them off the main thread, so it was always
        # the thread without the timeout.
        #
        # Asking again needs no signal and reads the same in a thread as
        # in a process. The pause between two tries starts short, so a
        # lock that frees up in a moment costs almost nothing, and grows
        # to 50ms, so a long wait costs a handful of syscalls a second.
        deadline = time.monotonic() + timeout
        wait_time = 0.001
        while True:
            lock_status = self._acquire_lock_atomic(exclusive=exclusive,
                                                block=False)
            if lock_status:
                return True
            time_left = deadline - time.monotonic()
            if time_left <= 0:
                return False
            time.sleep(min(wait_time, time_left))
            wait_time = min(wait_time * 2, 0.05)

    def _acquire_lock_atomic(self, exclusive=False, block=True):
        """ Do atomic lock acquiring. """
        if exclusive:
            if block:
                flags = fcntl.LOCK_EX
            else:
                flags = fcntl.LOCK_EX | fcntl.LOCK_NB
        else:
            if block:
                flags = fcntl.LOCK_SH
            else:
                flags = fcntl.LOCK_SH | fcntl.LOCK_NB
        lock_status = False
        while True:
            # Make sure we have a FD.
            self.ensure_fd()
            # Lock the FD.
            try:
                fcntl.flock(self.fd, flags)
                lock_status = True
            except BlockingIOError:
                lock_status = False
            except IOError:
                lock_status = False
            except TimeoutReached as err:
                msg = _("Timeout waiting for lock.")
                raise LockWaitTimeout(msg) from err
            # Make sure the locked FD was not removed.
            if self.check_inode():
                break
            self.release_lock()
        return lock_status

    def release_lock(self):
        """ Release flock. """
        try:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
        except ValueError:
            pass
        except IOError:
            pass

    def close(self, *args, **kwargs):
        if not self.fd:
            return
        return self.fd.close(*args, **kwargs)

    def unlink(self, force=False, ignore_inode=False):
        """ Remove file if its not used anymore. """
        if not force:
            # Make sure file is not used when doing unlink.
            try:
                self.acquire_lock(exclusive=True, block=False)
            except Exception:
                return False
        # Make sure we do not deleted a recreated file.
        if not ignore_inode:
            if not self.check_inode():
                if not force:
                    self.release_lock()
                return False
        # Remove file.
        self.fd.unlink()
        return True

def copy_file(src, dst):
    """ Copy file and perserving ownership and permissions. """
    try:
        shutil.copy2(src, dst)
        st = os.stat(src)
        os.chown(dst, st[stat.ST_UID], st[stat.ST_GID])
    except Exception as e:
        msg = _("Failed to copy file: {src} > {dst}: {error}")
        msg = msg.format(src=src, dst=dst, error=e)
        raise OTPmeException(msg) from e

def list_dir(directory, sort_by="name"):
    """ List directory index and ignore if directory does not exist. """
    _list = []
    try:
        _list = os.listdir(directory)
    except OSError as e:
        if e.errno != 2:
            raise
    # What create_file() was writing when a power failure stopped it is
    # not a file of this directory.
    _list = [x for x in _list if not is_replace_file(x)]
    # Sort functions to handle dirs/files removed while listing.
    def sort_by_ctime(x):
        try:
            ctime = os.path.getctime(os.path.join(directory, x))
        except OSError:
            ctime = 0
        return ctime
    def sort_by_mtime(x):
        try:
            mtime = os.path.getmtime(os.path.join(directory, x))
        except FileNotFoundError:
            mtime = 0
        return mtime
    if sort_by == "name":
        _list.sort()
    elif sort_by == "ctime":
        _list.sort(key=sort_by_ctime)
    elif sort_by == "mtime":
        _list.sort(key=sort_by_mtime)
    else:
        msg = _("Unknown sort_by: {sort_by}")
        msg = msg.format(sort_by=sort_by)
        raise OTPmeException(msg)
    return _list

def create_dir(path, user=None, group=True,
    mode=0o770, user_acls=None, group_acls=None):
    """ Create a directory with sub directories if it not exists """
    if user_acls is None:
        user_acls = []
    if group_acls is None:
        group_acls = []
    if not user or not group:
        from otpme.lib import config
        user = config.user
        group = config.group

    if os.path.exists(path):
        return

    count = 1
    for i in path.split("/"):
        directory = f'/{"/".join(path.split("/")[1:count])}'
        if not os.path.exists(directory):
            # Another process may create it between the check and here,
            # e.g. sync workers writing objects into the same new
            # directory. That is what we wanted, so on with the next part.
            # Raised, the rest of the path was never created.
            try:
                os.mkdir(directory)
            except FileExistsError:
                count += 1
                continue
            # Set ownership.
            set_fs_ownership(path=directory,
                            user=user,
                            group=group)
            # Set permissions.
            set_fs_permissions(path=directory,
                            mode=mode,
                            user_acls=user_acls,
                            group_acls=group_acls)
        count += 1

def remove_dir(path, recursive=False,
    remove_non_empty=False, fail_on_non_empty=False):
    """ Remove given directory. """
    if recursive and remove_non_empty:
        shutil.rmtree(path)
        return
    if not recursive:
        os.rmdir(path)
        return
    x = path
    while True:
        if x != path:
            # The empty parents are only removed where it can be done.
            # Others remove their own entries of the same parent at the
            # same time (clusterd deleting several conf_result objects of
            # a host): one of them takes the parent away, or puts a new
            # entry into it, between our look and our rmdir. That was a
            # failed commit of a delete that was done.
            if not _remove_empty_parent(x):
                break
            x = "/".join(x.split("/")[:-1])
            continue
        if len(os.listdir(x)) > 0:
            if fail_on_non_empty:
                msg = _("Directory not empty: {directory}")
                msg = msg.format(directory=x)
                raise Exception(msg)
            break
        os.rmdir(x)
        x = "/".join(x.split("/")[:-1])

def _remove_empty_parent(directory):
    """ Remove an empty parent, True if it was removed. """
    try:
        if len(os.listdir(directory)) > 0:
            return False
        os.rmdir(directory)
    except FileNotFoundError:
        return False
    except OSError as e:
        if e.errno in (errno.ENOTEMPTY, errno.EEXIST):
            return False
        raise
    return True

def read_file(path, read_mode="r", compression=None):
    """ Atomic file read..

    Which compression the file has is looked for in the file itself
    unless the caller says. Looking means libmagic reading the beginning
    of it, about half a millisecond, which is worth it where nobody
    knows and is waste where the same code wrote the file. So: the name
    of a compression to use that one, False for a file that has none,
    and None or "auto" to look. The argument was taken before this and
    then ignored, so everything that passed one paid for the look
    anyway.
    """
    from otpme.lib import stuff
    # Get file real path to ensure working locking (e.g. on symlink).
    file_real_path = os.path.realpath(path)
    if not os.path.exists(file_real_path):
        msg = _("No such file or directory: {path}")
        msg = msg.format(path=path)
        raise FileNotFoundError(msg)
    if compression is None or compression == "auto":
        try:
            _compression = stuff.get_compression_type(file_real_path)
        except OTPmeException:
            _compression = None
    else:
        _compression = compression
    if _compression:
        read_mode = "rb"
    # Get flock. Opened without O_CREAT: a file removed after the check
    # above was brought back by us, empty, and read as if it held nothing
    # (6 % of the reads with files being removed, in a test). It is a
    # FileNotFoundError now, as it is for one that was gone before.
    fd = AtomicFileLock(path=file_real_path,
                        mode=read_mode,
                        flags=os.O_RDONLY,
                        read_lock=True,
                        auto_open=False)
    if not os.path.exists(file_real_path):
        msg = _("File deleted while waiting for lock: {path}")
        msg = msg.format(path=file_real_path)
        raise FileNotFoundError(msg)
    # Read file content.
    try:
        file_content = fd.read()
    finally:
        fd.release_lock()
        fd.close()
    if _compression:
        file_content = stuff.decompress(file_content, compression=_compression)
    return file_content

def get_replace_path(path):
    """ The file create_file() writes before it takes the place of <path>.

    In the same directory, as a rename only replaces a file atomically
    within one filesystem. Always the same name: create_file() holds the
    lock of <path> while it writes it, so there is never more than one
    writer, and what a power failure leaves of it is overwritten by the
    next write. Hidden, and left out by list_dir(), so a directory that
    is read file by file -- a transaction journal -- does not take it for
    one of its own.
    """
    directory, name = os.path.split(path)
    return os.path.join(directory, f".{name}{REPLACE_SUFFIX}")

def is_replace_file(name):
    """ Whether <name> is one of the files get_replace_path() names. """
    return name.startswith(".") and name.endswith(REPLACE_SUFFIX)

def copy_posix_acl(src_path, dst_fd):
    """ Give <dst_fd> the access ACL of <src_path>, where it has one.

    Read by path: that needs no right to read the file, which a process
    that may only write it does not have.
    """
    try:
        acl = os.getxattr(src_path, POSIX_ACL_XATTR)
    except OSError as e:
        # No ACL, or a filesystem without them.
        if e.errno in (errno.ENODATA, errno.ENOTSUP):
            return
        raise
    os.setxattr(dst_fd, POSIX_ACL_XATTR, acl)

def fsync_path(path):
    """ fsync a file or a directory by its path. """
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def replace_file(path, content, write_mode="w", file_existed=True,
    user=None, group=None, mode=0o660, user_acls=None, group_acls=None):
    """ Write <content> to a file of its own and put it in place of <path>.

    So <path> holds the old content or the new, never part of one. In
    place -- cut to nothing, then written -- a power failure in between
    left it empty or cut off, and that is what took objects with it: the
    replay of a transaction could not read the file it had to add to.

    No fsync by default: what ext4 does for a file that replaces another
    by rename (data=ordered, auto_da_alloc) puts the data on disk before
    the rename. A crash then loses the last seconds, but leaves no file
    broken. FSYNC_FILE_WRITES in otpme.conf (config.fsync_file_writes)
    syncs the file before the rename and its directory after it, for a
    filesystem that does not, at milliseconds a file.

    The new file is given what the old one had: owner, group, mode and
    access ACL. A file that is new gets what create_file() always gave
    it. Returns False where the file cannot be replaced, and create_file()
    writes it in place then, as before:

      * it has more than one link, which a new file would not keep,
      * it belongs to somebody else and we are not root, so we could not
        give the new one the same owner,
      * we may write the file but not create one in its directory.
    """
    from otpme.lib import config
    old_stat = None
    if file_existed:
        try:
            old_stat = os.stat(path)
        except FileNotFoundError:
            old_stat = None
    if old_stat:
        if old_stat.st_nlink > 1:
            return False
        euid = os.geteuid()
        if euid != 0 and old_stat.st_uid != euid:
            return False
    tmp_path = get_replace_path(path)
    old_umask = os.umask(0o000)
    try:
        tmp_fd = os.open(tmp_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    except PermissionError:
        return False
    finally:
        os.umask(old_umask)
    try:
        with os.fdopen(tmp_fd, write_mode) as tmp_file:
            tmp_file.write(content)
            tmp_file.flush()
            if old_stat:
                tmp_fileno = tmp_file.fileno()
                tmp_stat = os.fstat(tmp_fileno)
                if (tmp_stat.st_uid, tmp_stat.st_gid) \
                != (old_stat.st_uid, old_stat.st_gid):
                    try:
                        os.fchown(tmp_fileno, old_stat.st_uid, old_stat.st_gid)
                    except PermissionError:
                        # A group we are not in, as somebody who is not
                        # root.
                        os.unlink(tmp_path)
                        return False
                os.fchmod(tmp_fileno, stat.S_IMODE(old_stat.st_mode))
                # After the mode, which changes the mask of an ACL.
                copy_posix_acl(path, tmp_fileno)
        if not old_stat:
            set_fs_ownership(path=tmp_path,
                            user=user,
                            group=group,
                            recursive=False)
            set_fs_permissions(path=tmp_path,
                                mode=mode,
                                user_acls=user_acls or [],
                                group_acls=group_acls or [],
                                recursive=False)
        fsync_writes = config.fsync_file_writes
        # Data, owner and mode on disk before the file takes the place
        # of the old one ...
        if fsync_writes:
            fsync_path(tmp_path)
        os.replace(tmp_path, path)
        # ... and the rename itself before we go on.
        if fsync_writes:
            fsync_path(os.path.dirname(path))
    except BaseException:
        try:
            os.unlink(tmp_path)
        except FileNotFoundError:
            pass
        raise
    return True

def create_new_file(path, content, write_mode="w", user=None, group=None,
    mode=0o660, user_acls=None, group_acls=None):
    """ Bring a new file into being with everything it is to hold.

    create_file() opens <path>, which creates it, and takes the lock
    after that. In between it is there and empty, and a reader that
    finds it can get the lock first: clusterd read a journal entry that
    way ("EMPTY: no JSON found"), about 4 % of the reads with two writers
    and four readers in a test.

    So it is written without a name (O_TMPFILE, which also leaves nothing
    behind on a crash) and gets one when it is complete. link() does not
    replace what is there. Returns False where this did not work -- the
    file came up in the meantime, or the filesystem cannot do it -- and
    create_file() goes its usual way then.
    """
    from otpme.lib import config
    directory = os.path.dirname(path) or "."
    old_umask = os.umask(0o000)
    try:
        tmp_fd = os.open(directory, os.O_TMPFILE | os.O_WRONLY, 0o600)
    except OSError:
        return False
    finally:
        os.umask(old_umask)
    fd_path = f"/proc/self/fd/{tmp_fd}"
    try:
        with os.fdopen(tmp_fd, write_mode) as tmp_file:
            tmp_file.write(content)
            tmp_file.flush()
            set_fs_ownership(path=fd_path,
                            user=user,
                            group=group,
                            recursive=False)
            set_fs_permissions(path=fd_path,
                                mode=mode,
                                user_acls=user_acls or [],
                                group_acls=group_acls or [],
                                recursive=False)
            if config.fsync_file_writes:
                os.fsync(tmp_fd)
            # With a directory fd, though the path is absolute: without
            # one Python calls link() and not linkat(), which does not
            # follow the link in /proc and fails with EXDEV.
            dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.link(fd_path, path, src_dir_fd=dir_fd, follow_symlinks=True)
            finally:
                os.close(dir_fd)
    except OSError:
        return False
    # What a power failure left of an earlier write. Nothing replaces it
    # on this way, and it would keep its directory from being removed.
    try:
        os.unlink(get_replace_path(path))
    except OSError:
        pass
    if config.fsync_file_writes:
        fsync_path(directory)
    return True

def create_file(path, content=None, user=None, group=True, mode=0o660,
    flags=None, user_acls=None, group_acls=None, write_mode="w",
    compression=None, lock=True):
    """ Create file with content and sane permissions. """
    if user_acls is None:
        user_acls = []
    if group_acls is None:
        group_acls = []
    from otpme.lib import stuff
    if not user or not group:
        from otpme.lib import config
        user = config.user
        group = config.group

    if content is None:
        content = ""

    if compression:
        write_mode = "wb"
        content = stuff.compress(content, compression=compression)

    # Get file real path to ensure working locking (e.g. on symlink).
    file_real_path = os.path.realpath(path)

    file_existed = False
    if os.path.exists(file_real_path):
        file_existed = True

    # A new file is never there without its content.
    if not file_existed and flags is None:
        if create_new_file(file_real_path, content,
                            write_mode=write_mode,
                            user=user,
                            group=group,
                            mode=mode,
                            user_acls=user_acls,
                            group_acls=group_acls):
            return
        file_existed = os.path.exists(file_real_path)

    # Open file.
    fd = AtomicFileLock(path=file_real_path,
                        mode=write_mode,
                        flags=flags,
                        write_lock=True,
                        perms=mode)
    try:
        replaced = replace_file(file_real_path, content,
                                write_mode=write_mode,
                                file_existed=file_existed,
                                user=user,
                                group=group,
                                mode=mode,
                                user_acls=user_acls,
                                group_acls=group_acls)
    except Exception:
        fd.close()
        fd.release_lock()
        raise
    if replaced:
        fd.close()
        fd.release_lock()
        return

    # Where the file cannot be replaced, it is written in place, as it
    # always was: cut to nothing and written again.
    from otpme.lib import config
    fd.truncate()
    fd.write(content)
    if config.fsync_file_writes:
        fd.flush()
        os.fsync(fd.fileno())
        if not file_existed:
            fsync_path(os.path.dirname(file_real_path))
    fd.close()

    if not file_existed:
        # Set ownership.
        set_fs_ownership(path=file_real_path,
                        user=user,
                        group=group,
                        recursive=False)
        # Set permissions.
        set_fs_permissions(path=file_real_path,
                            mode=mode,
                            user_acls=user_acls,
                            group_acls=group_acls,
                            recursive=False)
    # Release flock.
    fd.release_lock()

def create_temp_file(content, tmp_dir="/tmp", user=False,
    group=True, mode=0o660, user_acls=None, group_acls=None):
    """ Create temp file with content 'content' and sane permissions.

    Uses tempfile.mkstemp() which creates the file atomically with
    O_CREAT|O_EXCL|O_RDWR and mode 0o600 from the start. This avoids
    the symlink-race and world-readable permission window that a
    two-step create-then-chmod approach has in a shared /tmp.
    """
    if user_acls is None:
        user_acls = []
    if group_acls is None:
        group_acls = []
    import tempfile
    if not user or not group:
        from otpme.lib import config
        user = config.user
        group = config.group

    fd, temp_file = tempfile.mkstemp(suffix=".tmp", dir=tmp_dir)
    try:
        if content is None:
            content = ""
        if isinstance(content, str):
            content = content.encode("utf-8")
        os.write(fd, content)
    finally:
        os.close(fd)

    set_fs_ownership(path=temp_file,
                    user=user,
                    group=group,
                    recursive=False)
    set_fs_permissions(path=temp_file,
                        mode=mode,
                        user_acls=user_acls,
                        group_acls=group_acls,
                        recursive=False)
    return temp_file

def symlink(src, dst):
    """ Create symlink. """
    try:
        os.symlink(src, dst)
    except Exception as e:
        msg = _("Failed to create symlink: {src} > {dst}: {error}")
        msg = msg.format(src=src, dst=dst, error=e)
        raise OTPmeException(msg) from e

def touch(path, user=None, group=True, mode=0o660,
    user_acls=None, group_acls=None):
    """ Create empty file """
    if user_acls is None:
        user_acls = []
    if group_acls is None:
        group_acls = []
    if not user or not group:
        from otpme.lib import config
        user = config.user
        group = config.group
    set_permissions = False
    if not os.path.exists(path):
        set_permissions = True
    Path(path).touch()
    if not set_permissions:
        return
    # Set ownership.
    set_fs_ownership(path=path,
                    user=user,
                    group=group,
                    recursive=False)
    # Set permissions.
    set_fs_permissions(path=path,
                    mode=mode,
                    user_acls=user_acls,
                    group_acls=group_acls,
                    recursive=False)

def delete(path):
    """ Atomic deletion. """
    if os.path.islink(path):
        try:
            os.remove(path)
        except Exception as e:
            msg = _("Failed to remove symlink: {path}: {error}")
            msg = msg.format(path=path, error=e)
            raise OTPmeException(msg) from e
        return True
    # Lock file.
    fd = AtomicFileLock(path=path, mode="w", write_lock=True)
    try:
        fd.unlink()
    except Exception as e:
        msg = _("Failed to delete file: {path}: {error}")
        msg = msg.format(path=path, error=e)
        raise OTPmeException(msg) from e
    finally:
        fd.close()
    return True

def set_fs_ownership(path, user, group=None, recursive=False):
    """
    Sets owner and group:
        if group is True we set gid to the primary group of user (default)
        if group is False we do not touch group ownership
        if group is set we set gid to the gid of the given group
    """
    from otpme.lib import stuff
    def get_gid(group):
        """ Get GID from group. """
        # If group is True we set gid to the primary group of user.
        # If group is False we do not touch group ownership.
        # If group is set we set gid to the gid of the given group.
        if group is True:
            gid = stuff.cached_getpwnam(user).pw_gid
        elif not group:
            gid = -1
        else:
            gid = stuff.cached_getgrnam(group).gr_gid
        return gid

    # Get GID.
    gid = get_gid(group)

    # Only root can change ownership. Use os.geteuid() directly instead of
    # routing through psutil: it's a single cheap syscall, reflects
    # privilege-dropping (setuid) immediately, and avoids the ~4 /proc file
    # opens psutil does per call.
    euid = os.geteuid()
    if euid == 0:
        change_owner = True
    else:
        file_stat_uid = os.stat(path).st_uid
        # If the given file is not owned by the current system user we cannot
        # change ownership.
        if file_stat_uid != euid:
            return
        # If the current user is not member of the destination group we cannot
        # change ownership.
        if gid not in os.getgroups():
            return
        change_owner = False

    # Get UID.
    if change_owner:
        uid = stuff.cached_getpwnam(user).pw_uid
    else:
        uid = -1

    # Just change permissions of path if not called with recursive=True.
    if not recursive:
        os.chown(path, uid, gid)
        return

    # Check if path is a directory.
    if os.path.isdir(path):
        for root, dirs, files in os.walk(path):
            # There is no need to differentiate between dirs and files so we
            # call it objects.
            objects = files
            # We want to catch all files and dirs recursive. So we just need to
            # add every directory root because every dir is also listed as root
            # on the next run.
            objects.insert(0, root)

            for object in objects:
                object_path = os.path.join(root, object)
                os.chown(object_path, uid, gid)
    else:
        # Set ownership of file.
        os.chown(path, uid, gid)

def set_fs_permissions(path, mode, user_acls=None, group_acls=None, recursive=False):
    """ Sets filesystem permissions """
    if user_acls is None:
        user_acls = []
    if group_acls is None:
        group_acls = []
    apply_acls = False

    if user_acls or group_acls:
        import posix1e
        apply_acls = True
        mode_map = {
                    0 : "---",
                    1 : "--x",
                    2 : "-w-",
                    3 : "-wx",
                    4 : "r--",
                    5 : "r-x",
                    6 : "rw-",
                    7 : "rwx",
                }
        owner_perms =f"u::{mode_map[int(str(oct(mode))[-3])]}"
        group_perms = f"g::{mode_map[int(str(oct(mode))[-2])]}"
        others_perms = f"o::{mode_map[int(str(oct(mode))[-1])]}"
        mask_perms = "m::rwx"

        acl_structure = [
                owner_perms,
                ",".join(user_acls),
                group_perms,
                ",".join(group_acls),
                mask_perms,
                others_perms,
                ]

        acl_text = ""
        for i in acl_structure:
            if not i:
                continue
            if not acl_text:
                acl_text = f"{acl_text}{i}"
            else:
                acl_text = f"{acl_text},{i}"

        new_acl = posix1e.ACL(text=acl_text)

    # Just change permissions of path if not called with recursive=True.
    if not recursive:
        os.chmod(path, mode)
        if apply_acls:
            new_acl.applyto(path)
        return

    for root, dirs, files in os.walk(path):
        # There is no need to differentiate between dirs and files so we call it
        # objects.
        objects = files
        # We want to catch all files and dirs recursive. So we just need to add
        # every directory root because every dir is also listed as root on the
        # next run.
        objects.insert(0,root)
        for o in objects:
            object_path = os.path.join(root, o)
            os.chmod(object_path, mode)
            if not apply_acls:
                continue
            new_acl.applyto(object_path)

def _ensure_owner_and_mode(path, user, group, mode):
    """ Set owner, group and mode of <path> where they are not what they
    should be.

    Only there: a chown or chmod sets the ctime of the file, also when
    it changes nothing. Done on every start of an OTPme command as root
    (otpme_config.create_paths()), every backup took otpme.key and
    otpme.uuid for changed and read them again, and so did everything
    else that goes by the ctime.
    """
    from otpme.lib import stuff
    st = os.stat(path)
    uid = stuff.cached_getpwnam(user).pw_uid
    if group is True:
        gid = stuff.cached_getpwnam(user).pw_gid
    elif not group:
        gid = st.st_gid
    else:
        gid = stuff.cached_getgrnam(group).gr_gid
    if st.st_uid != uid or st.st_gid != gid:
        set_fs_ownership(path=path, user=user, group=group, recursive=False)
    if stat.S_IMODE(st.st_mode) != mode:
        set_fs_permissions(path=path, mode=mode, recursive=False)

def ensure_fs_permissions(directories=None, files=None,
    files_create=None, user=None, group=None):
    """
    Make sure needed directories and files exists with the correct permissions
    """
    if not user or not group:
        from otpme.lib import config
        user = config.user
        group = config.group

    if directories:
        for d in directories:
            if not os.path.exists(d):
                create_dir(d, user=user, group=group)
            _ensure_owner_and_mode(d, user, group, directories[d])

    if files:
        for f in files:
            if os.path.exists(f):
                _ensure_owner_and_mode(f, user, group, files[f])

    if files_create:
        for f in files_create:
            parent_dir = os.path.dirname(f)
            if not os.path.exists(parent_dir):
                msg = _("Cannot create file '{filename}'. Directory does not exist: {parent_dir}")
                msg = msg.format(filename=f, parent_dir=parent_dir)
                raise OTPmeException(msg)
            # Create empty file if it does not exists.
            if not os.path.exists(f):
                touch(f, user=user, group=group)
            # Set ownership and permissions.
            _ensure_owner_and_mode(f, user, group, files_create[f])

def read_data_file(filename, *args, **kwargs):
    _file = JsonFile(filename)
    return _file.read(*args, **kwargs)

def trim_increment_ids(object_config):
    """ Keep the last MAX_INCREMENT_IDS increment IDs of an object.

    They are there so a replay does not apply an increment twice that
    its write had applied already. A replay repeats the last write of an
    object -- changes to one object are made one after the other, and a
    change is refused while an older transaction of the object is left
    to replay (backend.replay_before_change()) -- so the IDs of that
    write are what it needs. The rest is kept as a margin for a way of
    writing that does not go through there. Kept all, they were never
    dropped: up to three quarters of an object file, read and written
    again on every change.
    """
    try:
        increment_ids = object_config['INCREMENT_IDS']
    except KeyError:
        return
    increment_ids = valid_increment_ids(increment_ids)
    object_config['INCREMENT_IDS'] = increment_ids[-MAX_INCREMENT_IDS:]

def valid_increment_ids(increment_ids):
    """ The increment IDs of the current format, a list of md5 strings.

    Before 834059c8 an entry was [time, md5] of all increments of a
    write. Such an ID never equals one of a single increment, so it
    cannot stop a replay from applying one twice; it is dropped.
    """
    return [x for x in increment_ids if isinstance(x, str)]

def write_data_file(filename, *args, **kwargs):
    _file = JsonFile(filename)
    return _file.write(*args, **kwargs)

#def read_data_file(object_id, object_uuid, *args, **kwargs):
#    _file = SQLiteFile(object_id, object_uuid)
#    return _file.read(*args, **kwargs)
#
#def write_data_file(object_id, object_uuid, *args, **kwargs):
#    _file = SQLiteFile(object_id, object_uuid)
#    return _file.write(*args, **kwargs)
#
#def delete_data_file(object_uuid):
#    from otpme.lib.db_dict import SQLiteDict
#    _dict = SQLiteDict(uuid=object_uuid)
#    _dict.drop()

def write_lock(write=True):
    """ Decorator to handle write lock. """
    def wrapper(f):
        @wraps(f)
        def wrapped(self, *f_args, **f_kwargs):
            from otpme.lib import locking
            lock_id = self.file_path.replace("/", ":")
            try:
                _lock = locking.acquire_lock(lock_type=FILE_LOCK_TYPE,
                                            lock_id=lock_id, write=write)
            except OTPmeException as e:
                msg = _("Failed to acquire file lock: {file_path}: {error}")
                msg = msg.format(file_path=self.file_path, error=e)
                raise ObjectLocked(msg) from e
            # Call given class method.
            try:
                result = f(self, *f_args, **f_kwargs)
            finally:
                _lock.release_lock()
            return result
        return wrapped
    return wrapper

class JsonFile(object):
    def __init__(self, file_path):
        from otpme.lib import config
        # Get file real path to ensure working locking (e.g. on symlink).
        file_real_path = os.path.realpath(file_path)
        self.file_path = file_real_path
        self.logger = config.logger

    def read_file(self):
        try:
            file_content = read_file(self.file_path, compression="auto")
        except Exception as e:
            log_msg = _("Failed to read file: {file_path}: {error}", log=True)[1]
            log_msg = log_msg.format(file_path=self.file_path, error=e)
            self.logger.critical(log_msg)
            raise
        try:
            object_config = json.loads(file_content)
        except Exception as e:
            log_msg = _("Failed to load file: {file_path}: {error}", log=True)[1]
            log_msg = log_msg.format(file_path=self.file_path, error=e)
            self.logger.critical(log_msg)
            raise
        return object_config

    def write_file(self, object_config, user=None,
        group=None, mode=0o660, user_acls=None, group_acls=None):
        if user_acls is None:
            user_acls = []
        if group_acls is None:
            group_acls = []
        from otpme.lib import config
        compression = None
        if config.object_json_compression:
            compression = config.object_json_compression
        if config.prettify_object_json:
            file_content = json.dumps(object_config, sort_keys=True, indent=4)
        else:
            file_content = json.dumps(object_config)
        try:
            create_file(path=self.file_path,
                        content=file_content,
                        compression=compression,
                        user=user,
                        group=group,
                        mode=mode,
                        user_acls=user_acls,
                        group_acls=group_acls)
        except Exception as e:
            log_msg = _("Failed to write file: {file_path}: {error}", log=True)[1]
            log_msg = log_msg.format(file_path=self.file_path, error=e)
            self.logger.critical(log_msg)
            # Said and passed on. Swallowed, a write that did not happen
            # looked like one that did: the transaction it belonged to was
            # committed and removed, journal and all, and the journal was
            # the one copy of the data left.
            raise

    def read(self, parameters=None):
        """ Import bash style config file into dictionary. """
        from otpme.lib import config
        try:
            if os.environ['OTPME_DEBUG_FILE_READ'] == "True":
                debug_print = True
                if config.debug_daemons:
                    if config.daemon_name:
                        if config.daemon_name not in config.debug_daemons:
                            debug_print = False
                if debug_print:
                    print(f"READ: {self.file_path}")
        except Exception:
            pass

        if not os.path.exists(self.file_path):
            msg = _("No such file or directory: {file_path}")
            msg = msg.format(file_path=self.file_path)
            raise OTPmeException(msg)

        object_config = self.read_file()
        if parameters:
            for attr in dict(object_config):
                if attr in parameters:
                    continue
                object_config.pop(attr)

        return object_config

    @write_lock(write=True)
    def write(self, object_config, full_data_update=None,
        user=None, group=True, mode=0o660,
        user_acls=None, group_acls=None):
        """ Write dictionary to JSON config file. """
        from otpme.lib import stuff
        from otpme.lib import config

        if user_acls is None:
            user_acls = []
        if group_acls is None:
            group_acls = []

        if user is None:
            user = config.user

        try:
            if os.environ['OTPME_DEBUG_FILE_WRITE'] == "True":
                debug_print = True
                if config.debug_daemons:
                    if config.daemon_name:
                        if config.daemon_name not in config.debug_daemons:
                            debug_print = False
                if debug_print:
                    print(f"WRITE: {self.file_path}")
        except Exception:
            pass

        if not isinstance(object_config, dict):
            msg = _("<object_config> must be dict not {config_type}")
            msg = msg.format(config_type=type(object_config))
            raise OTPmeException(msg)

        object_config = stuff.copy_object(object_config)

        # Get (and remove) modified attributes information from object config.
        try:
            modified_attributes = object_config.pop('MODIFIED_ATTRIBUTES')
        except KeyError:
            modified_attributes = []
        try:
            deleted_attributes = object_config.pop('DELETED_ATTRIBUTES')
        except KeyError:
            deleted_attributes = []
        try:
            list_attributes = object_config['LIST_ATTRIBUTES']
        except KeyError:
            list_attributes = []
        try:
            dict_attributes = object_config['DICT_ATTRIBUTES']
        except KeyError:
            dict_attributes = []
        try:
            incremental_updates = object_config.pop('INCREMENTAL_UPDATES')
        except KeyError:
            incremental_updates = []
        try:
            modified_attributes.remove("INCREMENTAL_UPDATES")
        except ValueError:
            pass

        if full_data_update is True:
            trim_increment_ids(object_config)
            self.write_file(object_config,
                            user=user,
                            group=group,
                            mode=mode,
                            user_acls=user_acls,
                            group_acls=group_acls)
            return object_config

        new_file = False
        if not os.path.exists(self.file_path):
            new_file = True

        increment_ids = []
        _incremental_updates = []
        if not new_file:
            try:
                current_oc = self.read_file()
            except Exception as e:
                # Empty or cut off: a write that did not finish, by a
                # power failure or a full disk. Increments need the file
                # they go onto. What we were handed is the whole object
                # though -- ObjectConfig.encrypt() copies all of it and
                # only adds the markers -- so it is written whole. That
                # is how the replay of a transaction heals the file.
                log_msg = _("Unreadable object file, writing it whole: {file_path}: {error}", log=True)[1]
                log_msg = log_msg.format(file_path=self.file_path, error=e)
                self.logger.warning(log_msg)
                trim_increment_ids(object_config)
                self.write_file(object_config,
                                user=user,
                                group=group,
                                mode=mode,
                                user_acls=user_acls,
                                group_acls=group_acls)
                return object_config
            if incremental_updates:
                # Get increment IDs.
                try:
                    increment_ids = valid_increment_ids(current_oc["INCREMENT_IDS"])
                except KeyError:
                    increment_ids = []
                # Skip what the file has already: the replay of a write
                # that went through. Asked of the file alone, so two
                # increments of this write that look the same are both
                # applied -- two equal entries of a list are meant.
                written_ids = set(increment_ids)
                for x in incremental_updates:
                    new_incr_id = json.dumps(x)
                    new_incr_id = stuff.gen_md5(new_incr_id)
                    if new_incr_id in written_ids:
                        continue
                    increment_ids.append(new_incr_id)
                    _incremental_updates.append(x)

            _modified_attributes = modified_attributes.copy()
            for x in _incremental_updates:
                attr = x[1]
                action = x[2]
                value_type = x[3]
                dict_path = x[4]
                if attr in list_attributes:
                    value = x[5]
                    try:
                        current_list = current_oc[attr]
                    except KeyError:
                        current_oc[attr] = []
                        current_list = current_oc[attr]
                    if action == "add":
                        try:
                            index = x[6]
                        except IndexError:
                            index = -1
                        if index == -1:
                            current_list.append(value)
                        else:
                            current_list.insert(index, value)
                    elif action == "del":
                        try:
                            current_list.remove(value)
                        except ValueError:
                            pass
                    else:
                        msg = _("Unknown action: {action}")
                        msg = msg.format(action=action)
                        raise OTPmeException(msg)
                    current_oc[attr] = current_list
                if attr in dict_attributes:
                    if value_type == "list":
                        value = x[5]
                        try:
                            index = x[6]
                        except IndexError:
                            index = -1
                        key = dict_path[-1]
                    if value_type == "dict":
                        if action == "move_to_begin":
                            key = x[5]
                            value = None
                            index = None
                        elif action == "move_to_end":
                            key = x[5]
                            value = None
                            index = None
                        else:
                            key = x[5]
                            value = x[6]
                            index = -1
                    try:
                        current_dict = current_oc[attr]
                    except KeyError:
                        current_oc[attr] = {}
                        current_dict = current_oc[attr]
                    if dict_path:
                        value = incremental_update(current_dict,
                                                    action,
                                                    key,
                                                    dict_path,
                                                    value_type,
                                                    value=value,
                                                    index=index)
                        action = "add"
                        key = dict_path[0]
                    if action == "add":
                        current_dict[key] = value
                    elif action == "del":
                        try:
                            current_dict.pop(key)
                        except KeyError:
                            pass
                    elif action == "move_to_begin":
                        current_dict = OrderedDict(current_dict)
                        current_dict.move_to_end(key, last=False)
                        current_dict = dict(current_dict)
                    elif action == "move_to_end":
                        current_dict = OrderedDict(current_dict)
                        current_dict.move_to_end(key)
                        current_dict = dict(current_dict)
                    else:
                        msg = _("Unknown action: {action}")
                        msg = msg.format(action=action)
                        raise OTPmeException(msg)
                    current_oc[attr] = current_dict
                try:
                    _modified_attributes.remove(attr)
                except ValueError:
                    pass
            if modified_attributes:
                for attr in _modified_attributes:
                    try:
                        value = object_config[attr]
                    except Exception:
                        msg = _("Missing modified attribute: {attr}")
                        msg = msg.format(attr=attr)
                        raise OTPmeException(msg) from None
                    current_oc[attr] = value
            for attr in deleted_attributes:
                current_oc.pop(attr)
        else:
            # Set new increment ID.
            current_oc = object_config

        # Save increment ID.
        if _incremental_updates:
            current_oc['INCREMENT_IDS'] = increment_ids
        trim_increment_ids(current_oc)

        # Make sure data is written.
        self.write_file(current_oc,
                        user=user,
                        group=group,
                        mode=mode,
                        user_acls=user_acls,
                        group_acls=group_acls)
        return current_oc

class SQLiteFile(object):
    def __init__(self, object_id, object_uuid):
        from otpme.lib import config
        self.object_id = object_id
        self.object_uuid = object_uuid
        self.logger = config.logger

    def read(self, parameters=None):
        """ Import bash style config file into dictionary. """
        from otpme.lib.db_dict import SQLiteDict
        object_config = SQLiteDict(uuid=self.object_uuid)
        object_config = object_config.copy()
        if parameters:
            for attr in dict(object_config):
                if attr in parameters:
                    continue
                object_config.pop(attr)
        return object_config

    def write(self, object_config, full_data_update=None,
        user=None, group=True, mode=0o660, user_acls=None, group_acls=None):
        """ Write dictionary to JSON config file. """
        if user_acls is None:
            user_acls = []
        if group_acls is None:
            group_acls = []
        from otpme.lib import stuff
        from otpme.lib import config
        from otpme.lib.db_dict import SQLiteDict

        if user is None:
            user = config.user

        try:
            if os.environ['OTPME_DEBUG_FILE_WRITE'] == "True":
                debug_print = True
                if config.debug_daemons:
                    if config.daemon_name:
                        if config.daemon_name not in config.debug_daemons:
                            debug_print = False
                if debug_print:
                    print(f"WRITE: {self.file_path}")
        except Exception:
            pass

        if not isinstance(object_config, dict):
            msg = _("<object_config> must be dict not {config_type}")
            msg = msg.format(config_type=type(object_config))
            raise OTPmeException(msg)

        object_config = stuff.copy_object(object_config)

        # Get (and remove) modified attributes information from object config.
        try:
            modified_attributes = object_config.pop('MODIFIED_ATTRIBUTES')
        except KeyError:
            modified_attributes = []
        try:
            deleted_attributes = object_config.pop('DELETED_ATTRIBUTES')
        except KeyError:
            deleted_attributes = []
        try:
            list_attributes = object_config['LIST_ATTRIBUTES']
        except KeyError:
            list_attributes = []
        try:
            dict_attributes = object_config['DICT_ATTRIBUTES']
        except KeyError:
            dict_attributes = []
        try:
            incremental_updates = object_config.pop('INCREMENTAL_UPDATES')
        except KeyError:
            incremental_updates = []
        try:
            modified_attributes.remove("INCREMENTAL_UPDATES")
        except ValueError:
            pass

        new_db = False
        current_oc = SQLiteDict(uuid=self.object_uuid)
        try:
            current_oc['UUID']
        except KeyError:
            new_db = True

        if not new_db:
            new_incr_id = None
            if incremental_updates:
                # Generate increment ID.
                new_incr_id = json.dumps(incremental_updates)
                new_incr_id = stuff.gen_md5(new_incr_id)
                # Skip already written increment.
                try:
                    increment_ids = current_oc["INCREMENT_IDS"]
                except KeyError:
                    current_oc["INCREMENT_IDS"] = []
                    increment_ids = current_oc["INCREMENT_IDS"]
                #increment_ids = sorted(increment_ids)
                for x in increment_ids:
                    incr_id = x[1]
                    if new_incr_id == incr_id:
                        return

            if full_data_update is True:
                current_oc.clear()
                current_oc.bulk_insert(object_config)
                return

            _modified_attributes = modified_attributes.copy()
            for x in incremental_updates:
                attr = x[1]
                action = x[2]
                value_type = x[3]
                dict_path = x[4]
                if attr in list_attributes:
                    value = x[5]
                    try:
                        current_list = current_oc[attr]
                    except KeyError:
                        current_oc[attr] = []
                        current_list = current_oc[attr]
                    if action == "add":
                        #print("AAA", attr, value)
                        current_list.append(value)
                    elif action == "del":
                        try:
                            current_list.remove(value)
                        except ValueError:
                            pass
                    else:
                        msg = _("Unknown action: {action}")
                        msg = msg.format(action=action)
                        raise OTPmeException(msg)
                if attr in dict_attributes:
                    if value_type == "list":
                        value = x[5]
                        key = dict_path[-1]
                    if value_type == "dict":
                        key = x[5]
                        value = x[6]
                    try:
                        current_dict = current_oc[attr]
                    except KeyError:
                        current_oc[attr] = {}
                        current_dict = current_oc[attr]
                    if dict_path:
                        value = incremental_update(current_dict,
                                                    action,
                                                    key,
                                                    dict_path,
                                                    value_type,
                                                    value)
                        action = "add"
                        key = dict_path[0]
                    if action == "add":
                        current_dict[key] = value
                    elif action == "del":
                        try:
                            current_dict.pop(key)
                        except KeyError:
                            pass
                    else:
                        msg = _("Unknown action: {action}")
                        msg = msg.format(action=action)
                        raise OTPmeException(msg)
                    current_oc[attr] = current_dict
                try:
                    _modified_attributes.remove(attr)
                except ValueError:
                    pass
            if modified_attributes:
                for attr in _modified_attributes:
                    try:
                        value = object_config[attr]
                    except Exception:
                        msg = _("Missing modified attribute: {attr}")
                        msg = msg.format(attr=attr)
                        raise OTPmeException(msg) from None
                    current_oc[attr] = value
            for attr in deleted_attributes:
                current_oc.pop(attr)
        else:
            new_incr_id = None
            # Set new increment ID.
            current_oc.bulk_insert(object_config)
            try:
                increment_ids = current_oc["INCREMENT_IDS"]
            except KeyError:
                current_oc["INCREMENT_IDS"] = []
                increment_ids = current_oc["INCREMENT_IDS"]

        # Save increment ID.
        if new_incr_id:
            #try:
            #    _increment_ids = current_oc['INCREMENT_IDS']
            #except KeyError:
            #    current_oc['INCREMENT_IDS'] = []
            #    _increment_ids = current_oc['INCREMENT_IDS']
            #for x in _increment_ids:
            #    if x in increment_ids:
            #        continue
            #    increment_ids.append(x)
            increment_ids.append([time.time(), new_incr_id])
            #increment_ids = sorted(increment_ids)[-5:]
            #current_oc['INCREMENT_IDS'] = increment_ids
        current_oc.commit()
        current_oc.close()

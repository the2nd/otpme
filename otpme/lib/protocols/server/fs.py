# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import re
import time
import errno
import xattr
import struct
import json
import fnmatch
import secrets
from typing import Any
from functools import wraps
from typing import Optional

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import config

from otpme.lib.fscoding import decode_packet
# The extended attributes that carry a POSIX ACL, where the client finds
# them as well. The backup protocol imports them from here.
from otpme.lib.fscoding import ACL_XATTRS
from otpme.lib.protocols import status_codes
from otpme.lib.protocols.message import FS_AAD_LABEL
from otpme.lib.protocols.message import wrap as wrap_frame
from otpme.lib.protocols.message import unwrap as unwrap_frame
from otpme.lib.protocols.otpme_server import OTPmeServer1

from otpme.lib.exceptions import *

filehandlers = {}

REGISTER_BEFORE = []
REGISTER_AFTER = ['otpme.lib.protocols.otpme_server']

# The commands that change what is on the backing store. On a name the
# share needs for itself they are refused, see protected_names.
#
# A list and not a flag per handler, for the same reason as
# RESTORE_WRITE_COMMANDS in fs1.py: a command added later falls out of
# the test that holds this against the handler, so somebody has to say
# which of the two sides it belongs to.
WRITE_COMMANDS = (
                    "chmod",
                    "chown",
                    "create",
                    "link",
                    "mkdir",
                    "open",
                    "removexattr",
                    "rename",
                    "rmdir",
                    "setxattr",
                    "symlink",
                    "truncate",
                    "unlink",
                    "utimens",
                    "write",
                )

# Where a command carries the path it works on. rename, link and symlink
# carry two, and both of them have to be looked at: a name is as gone
# when something is renamed over it as when it is removed.
PATH_ARGS = ("path", "old", "new", "source", "target")

def _within_root(root: str, path: str) -> bool:
    """ True iff `path` is `root` itself or a descendant of `root`.

    Plain str.startswith is unsafe — with root="/srv/share" it would also
    accept "/srv/share-evil/...". commonpath compares whole components.
    Expects both args to be absolute, normalized paths (e.g. via abspath
    or realpath).
    """
    try:
        return os.path.commonpath([root, path]) == root
    except ValueError:
        return False

def with_root_path(allow_symlinks=False):
    def wrapper(f):
        @wraps(f)
        def wrapped(self, path, *args, **kwargs):
            # Get absolut path to prevent break out of root dir.
            path = os.path.abspath(self.root + path)
            if not _within_root(self.root, path):
                raise OSError(errno.ENOENT, "No such file or directory")
            if not allow_symlinks:
                path = os.path.realpath(path)
                if not _within_root(self.root, path):
                    raise OSError(errno.ENOENT, "No such file or directory")
            elif path != self.root:
                # These handlers must operate on a final-component symlink
                # itself (lstat/unlink/lchown/readlink), so we cannot realpath
                # the whole path. But an intermediate directory symlink must
                # not pivot outside the share: resolve the parent directory and
                # re-check, keeping only the final component unresolved.
                parent = os.path.realpath(os.path.dirname(path))
                if not _within_root(self.root, parent):
                    raise OSError(errno.ENOENT, "No such file or directory")
                path = os.path.join(parent, os.path.basename(path))
            return f(self, path, *args, **kwargs)
        return wrapped
    return wrapper

def _fh_arg(command_args):
    """ The handle of a request as a keyword, nothing without one: the
    restore mount of backupd overrides these methods, and gets none. """
    fh = command_args.get('fh')
    if not fh:
        return {}
    return {'fh': fh}

class OTPmeFsServer1(OTPmeServer1):
    """ Class that implements fileserver. """
    # Whether open() and create() give each open file a handle of its own,
    # see open(). The restore mount of backupd does not: what it serves
    # does not change while it is open.
    use_open_handles = True

    def __init__(self, **kwargs):
        # The open files of this connection by their handle, see open().
        self.open_handles = {}
        # Root dir.
        self._root = None
        # Share is readonly.
        self.read_only = False
        # The names a client must not change, by basename. Empty here:
        # a plain share has none, a file called otpmecryptfs.conf in it
        # is a file like any other. The encrypted ones fill it in, see
        # OTPmeFsP1 in fs1.py.
        self.protected_names = ()
        # Get logger.
        self.logger = config.logger
        # Create mode for new files.
        self.create_mode = None
        # Create mode for new directories.
        self.directory_mode = None
        # Force group ownership to given group.
        self.force_group_gid = None
        # Call parent class init.
        OTPmeServer1.__init__(self, **kwargs)

    def check_xattr(self, name):
        """ Check if we serve the given extended attribute.

        We only serve the POSIX ACLs: they are the permission model of a share
        and the backup stores them. Everything else (user.*, security.*,
        trusted.*) is application data the backup does not keep, so a share
        must not pretend to hold it -- it would be gone after a restore
        without anybody noticing. We report what a filesystem without xattr
        support reports instead.
        """
        if name in ACL_XATTRS:
            return
        raise OSError(errno.EOPNOTSUPP, "Operation not supported")

    @property
    def root(self) -> Optional[str]:
        return self._root

    @root.setter
    def root(self, value: Optional[str]) -> None:
        # Always normalize via realpath so the prefix checks in
        # with_root_path / _within_root operate on canonical paths
        # (no trailing slash, symlinks resolved).
        if value is None:
            self._root = None
            return
        self._root = os.path.realpath(value)

    @with_root_path()
    def chmod(self, path: str, mode: int) -> int:
        if self.read_only:
            raise PermissionError(errno.EROFS, "Permission denied")
        if self.create_mode:
            if os.path.isfile(path):
                raise PermissionError(errno.EACCES, "Permission denied")
        if self.directory_mode:
            if os.path.isdir(path):
                raise PermissionError(errno.EACCES, "Permission denied")
        return os.chmod(path, mode)

    @with_root_path(allow_symlinks=True)
    def chown(self, path: str, uid: int, gid: int) -> int:
        if self.read_only:
            raise PermissionError(errno.EROFS, "Permission denied")
        if self.force_group_gid:
            if gid != -1:
                raise PermissionError(errno.EACCES, "Permission denied")
        if os.path.islink(path):
            return os.lchown(path, uid, gid)
        return os.chown(path, uid, gid)

    @with_root_path()
    def create(self, path: str, mode, fi=None) -> int:
        global filehandlers
        if self.read_only:
            raise PermissionError(errno.EROFS, "Permission denied")
        old_umask = None
        if self.create_mode:
            mode = self.create_mode
            old_umask = os.umask(0)
        try:
            # No O_TRUNC. The kernel only asks for a create where it
            # believes the file is absent, and that belief can be out
            # of date: the client remembers an ENOENT for two seconds
            # (no_such_file_cache) and the kernel caches its own
            # lookups, so a file another client created in the meantime
            # would be emptied here. A real O_TRUNC on a file that is
            # there reaches us as open plus truncate, not as a create.
            #
            # Read and write for a handle of its own, see open().
            if self.use_open_handles:
                fh = self._open_rw(path, os.O_WRONLY | os.O_CREAT, mode)
            else:
                fh = os.open(path, os.O_WRONLY | os.O_CREAT, mode)
        finally:
            if old_umask is not None:
                os.umask(old_umask)
        if self.use_open_handles:
            # A create that fails gets no release: the descriptor is
            # closed here then.
            try:
                if self.force_group_gid:
                    os.chown(path, -1, self.force_group_gid)
            except Exception:
                os.close(fh)
                raise
            return self._add_open_handle(fh)
        try:
            fhs = filehandlers[path]
        except KeyError:
            fhs = {}
            filehandlers[path] = fhs
        fhs['write'] = fh
        if self.force_group_gid:
            os.chown(path, -1, self.force_group_gid)
        return 0

    @with_root_path(allow_symlinks=True)
    def getattr(self, path: str, fh: Optional[int] = None) -> dict[str, Any]:
        st = os.lstat(path)
        return {
            key.removesuffix('_ns'): getattr(st, key)
            for key in (
                'st_atime_ns',
                'st_ctime_ns',
                'st_gid',
                'st_mode',
                'st_mtime_ns',
                'st_nlink',
                'st_size',
                'st_uid',
                'st_blksize',
                'st_blocks',
                'st_atime_ns',
                'st_ctime_ns',
                'st_mtime_ns',
            )
        }

    @with_root_path()
    def mkdir(self, path: str, mode: int) -> int:
        if self.read_only:
            raise PermissionError(errno.EROFS, "Permission denied")
        old_umask = None
        if self.directory_mode:
            mode = self.directory_mode
            old_umask = os.umask(0)
        try:
            mkdir_result = os.mkdir(path, mode)
        finally:
            if old_umask is not None:
                os.umask(old_umask)
        if self.force_group_gid:
            os.chown(path, -1, self.force_group_gid)
        return mkdir_result

    @with_root_path()
    def readdir(self, path: str, permanent_cache=False, glob=None) -> list:
        """ List a directory including cacheable getattr/getxattr data.

        glob: fnmatch pattern (or a list of patterns) applied to FILES only.
        Non matching files are skipped entirely, so we neither stat them nor
        build getattr/getxattr cache entries for them (that is where the time
        goes, the readdir() itself is unavoidable). Directories are always
        listed: e.g. backup tree/ directories are shared between snapshots and
        thus carry no snapshot suffix.
        """
        if permanent_cache:
            cache_time = None
        else:
            cache_time = time.time()
        result = {'getattr':{}, 'getxattr':{}}
        if glob is None:
            entries = os.listdir(path)
        else:
            if isinstance(glob, str):
                glob = [glob]
            # Compile the patterns once instead of matching each entry
            # against each pattern.
            glob_re = "|".join([fnmatch.translate(x) for x in glob])
            glob_re = re.compile(glob_re)
            entries = []
            with os.scandir(path) as dir_entries:
                for dir_entry in dir_entries:
                    if not glob_re.match(dir_entry.name):
                        try:
                            # d_type based, so no extra stat() in the common
                            # case.
                            is_dir = dir_entry.is_dir(follow_symlinks=False)
                        except OSError:
                            is_dir = False
                        if not is_dir:
                            continue
                    entries.append(dir_entry.name)
        for entry in entries:
            entry_path = os.path.join(path, entry)
            # Strip only the root prefix, not every occurrence — a file named
            # like the root segment (e.g. root=/srv/share, entry=share-photo)
            # would otherwise lose characters with str.replace.
            entry_path = entry_path[len(self.root):]
            # getattr cache.
            result['getattr'][entry_path] = {}
            try:
                x_getattr = self.getattr(entry_path)
                result['getattr'][entry_path]['result'] = x_getattr
            except Exception as e:
                result['getattr'][entry_path]['exc'] = e.errno
            result['getattr'][entry_path]['cache_time'] = cache_time
            # getxattr cache.
            result['getxattr'][entry_path] = {}
            result['getxattr'][entry_path]['security.selinux'] = {}
            try:
                x_getxattr = self.getxattr(entry_path, "security.selinux")
                result['getxattr'][entry_path]['security.selinux']['result'] = x_getxattr.hex()
            except Exception as e:
                result['getxattr'][entry_path]['security.selinux']['exc'] = e.errno
            result['getxattr'][entry_path]['security.selinux']['cache_time'] = cache_time
            result['getxattr'][entry_path]['system.posix_acl_access'] = {}
            try:
                x_getxattr = self.getxattr(entry_path, "system.posix_acl_access")
                result['getxattr'][entry_path]['system.posix_acl_access']['result'] = x_getxattr.hex()
            except Exception as e:
                result['getxattr'][entry_path]['system.posix_acl_access']['exc'] = e.errno
            result['getxattr'][entry_path]['system.posix_acl_access']['cache_time'] = cache_time
        readdir = ['.', '..', *entries]
        result['readdir'] = readdir
        return result

    @with_root_path(allow_symlinks=True)
    def readlink(self, path: str) -> str:
        return os.readlink(path)

    @with_root_path(allow_symlinks=True)
    def rename(self, old: str, new: str):
        if self.read_only:
            raise PermissionError(errno.EROFS, "Permission denied")
        new = os.path.abspath(self.root + new)
        if not _within_root(self.root, new):
            raise OSError(errno.ENOENT, "No such file or directory")
        # Confine new's parent too so an intermediate directory symlink
        # cannot pivot the rename destination outside the share root.
        new_parent = os.path.realpath(os.path.dirname(new))
        if not _within_root(self.root, new_parent):
            raise OSError(errno.ENOENT, "No such file or directory")
        new = os.path.join(new_parent, os.path.basename(new))
        result = os.rename(old, new)
        # The handles are kept per path, so they have to follow the
        # rename. Two things went wrong when they did not. They were
        # never closed, because release() looks them up by path and
        # after a rename it arrives with the new one -- 20 open handles
        # for 20 files, measured, against a limit of 65536 per process.
        # And an open() of the old path found the entry and was answered
        # without opening anything, so a write to the old name went into
        # the renamed file.
        fhs = filehandlers.pop(old, None)
        # What the new name held is gone now, so its handles are of no
        # use to anybody.
        replaced = filehandlers.pop(new, None)
        if replaced is not None:
            for replaced_fh in replaced.values():
                try:
                    os.close(replaced_fh)
                except OSError:
                    pass
        if fhs is not None:
            filehandlers[new] = fhs
        return result

    @with_root_path()
    def rmdir(self, path: str) -> int:
        if self.read_only:
            raise PermissionError(errno.EROFS, "Permission denied")
        return os.rmdir(path)

    @with_root_path(allow_symlinks=True)
    def symlink(self, target: str, source: str):
        if self.read_only:
            raise PermissionError(errno.EROFS, "Permission denied")
        # Store the link content verbatim. Symlinks are resolved by the
        # client's VFS, not the server, so the on-disk content is opaque to
        # us. Server-side escapes are prevented where they matter: the
        # dereferencing handlers (open/read/write/link/...) run under
        # with_root_path() without allow_symlinks, so realpath() confinement
        # blocks any operation that would follow a link out of the share.
        result = os.symlink(source, target)
        if self.force_group_gid:
            os.lchown(target, -1, self.force_group_gid)
        return result

    @with_root_path()
    def truncate(self, path: str, length: int, fh: Optional[int] = None) -> int:
        if self.read_only:
            raise PermissionError(errno.EROFS, "Permission denied")
        with open(path, 'rb+') as f:
            f.truncate(length)
        return 0

    @with_root_path(allow_symlinks=True)
    def unlink(self, path: str) -> int:
        if self.read_only:
            raise PermissionError(errno.EROFS, "Permission denied")
        return os.unlink(path)

    @with_root_path(allow_symlinks=True)
    def utimens(self, path: str, times: Optional[tuple[int, int]] = None) -> int:
        now = time.time_ns()
        # follow_symlinks=False so we set the times of the symlink itself
        # (a legitimate op, like lutimes) instead of following a final
        # symlink out of the share. The parent dir is already realpath-
        # confined by the decorator; for a regular file this is identical
        # to the default behaviour.
        os.utime(path, ns=times or (now, now), follow_symlinks=False)
        return 0

    def _open_rw(self, path: str, flags: int, mode: int = 0o777) -> int:
        """ Open for a handle: one that is to write is opened to read as
        well. An encrypted share reads the block it writes into part of,
        through the same handle. Not as a second descriptor opened by
        the path when it is needed: by then the path may be another file.
        Without the right to read it is opened as asked. """
        if flags & os.O_ACCMODE == os.O_WRONLY:
            rw_flags = (flags & ~os.O_ACCMODE) | os.O_RDWR
            try:
                return os.open(path, rw_flags, mode)
            except PermissionError:
                pass
        return os.open(path, flags, mode)

    def _add_open_handle(self, fd: int) -> int:
        """ Keep <fd> and return its handle. A random number and not one
        counted up: after a reconnect, the kernel still has the handles
        of the connection before, and one of those must not hit a file
        opened on this one. The client sends a handle only on the
        connection it came from, this is the second guard. Never 0, that
        is no handle. """
        while True:
            fh = secrets.randbits(62) + 1
            if fh not in self.open_handles:
                break
        self.open_handles[fh] = fd
        return fh

    def _handle_fd(self, fh: Optional[int]) -> Optional[int]:
        """ The descriptor of handle <fh>, None for none or one we do not
        know -- of a client from before handles, or of the connection
        before a reconnect. Then the path is used, as it always was. """
        if not fh:
            return None
        return self.open_handles.get(fh)

    @with_root_path()
    def open(self, path: str, flags) -> int:
        """ Open <path> and answer the handle the kernel hands back with
        every read, write, fsync and release of this open file.

        Each open has a descriptor of its own, and only its release
        closes it. They used to be kept per path, one to read and one to
        write, and any release closed them: a file open twice was read
        or written through the path again after the first close -- and
        if another client had put a new file there by then, that was the
        new one. A descriptor holds the file it was opened on, as it
        does for a local one, renamed or replaced. """
        global filehandlers
        if self.use_open_handles:
            fd = self._open_rw(path, flags)
            return self._add_open_handle(fd)
        if flags & os.O_WRONLY:
            flag_type = "write"
        elif flags & os.O_RDWR:
            flag_type = "write"
        elif flags & os.O_APPEND:
            flag_type = "write"
        else:
            flag_type = "read"
        try:
            fhs = filehandlers[path]
        except KeyError:
            fhs = {}
            filehandlers[path] = fhs
        try:
            fh = fhs[flag_type]
        except KeyError:
            fh = os.open(path, flags)
            fhs[flag_type] = fh
        return 0

    @with_root_path()
    def read(self, path: str, size: int, offset: int, fh: Optional[int] = None) -> bytes:
        global filehandlers
        fd = self._handle_fd(fh)
        if fd is not None:
            return os.pread(fd, size, offset)
        try:
            fhs = filehandlers[path]
        except KeyError:
            fhs = {}
            filehandlers[path] = fhs
        try:
            fh = fhs['read']
        except KeyError:
            fh = os.open(path, os.O_RDONLY)
            fhs['read'] = fh
        os.lseek(fh, offset, os.SEEK_SET)
        data = os.read(fh, size)
        #os.close(fh)
        return data

    @with_root_path()
    def write(self, path: str, data, offset: int, fh: Optional[int] = None) -> int:
        global filehandlers
        if self.read_only:
            raise PermissionError(errno.EROFS, "Permission denied")
        fd = self._handle_fd(fh)
        if fd is not None:
            return os.pwrite(fd, data, offset)
        try:
            fhs = filehandlers[path]
        except KeyError:
            fhs = {}
            filehandlers[path] = fhs
        try:
            fh = fhs['write']
        except KeyError:
            fh = os.open(path, os.O_RDWR)
            fhs['write'] = fh
        os.lseek(fh, offset, os.SEEK_SET)
        write_status = os.write(fh, data)
        #os.fsync(fh)
        return write_status

    @with_root_path()
    def fsync(self, path: str, datasync: int = 0, fh: Optional[int] = None) -> int:
        """ Put the file on disk, and say so only once it is there.

        The handle we wrote through is used where there is one. There
        may not be: the handles are kept per path and release() drops
        them, so a file that was closed and is being synced by somebody
        who still has it open has none here. The file is opened for this
        in that case -- fsync does not need a writable handle, it syncs
        the file and not our view of it, and a read only share has to be
        able to answer this too.

        With the handle of an open file, its descriptor: the file it was
        opened on, whatever is at the path now.
        """
        global filehandlers
        fd = self._handle_fd(fh)
        if fd is None:
            fd = filehandlers.get(path, {}).get('write')
        own_fd = None
        if fd is None:
            own_fd = os.open(path, os.O_RDONLY)
            fd = own_fd
        try:
            if datasync:
                os.fdatasync(fd)
            else:
                os.fsync(fd)
        finally:
            if own_fd is not None:
                os.close(own_fd)
        return 0

    @with_root_path()
    def release(self, path: str, fh: Optional[int] = None) -> int:
        """ Close the descriptor of handle <fh>, and only that one. Without
        a handle we know, the ones kept for the path, as it always was. """
        global filehandlers
        fd = self._handle_fd(fh)
        if fd is not None:
            self.open_handles.pop(fh)
            os.close(fd)
            return 0
        try:
            fhs = filehandlers.pop(path)
        except KeyError:
            return 0
        try:
            read_fh = fhs['read']
        except KeyError:
            read_fh = None
        if read_fh:
            os.close(read_fh)
        try:
            write_fh = fhs['write']
        except KeyError:
            write_fh = None
        if write_fh:
            os.close(write_fh)
        return 0

    @with_root_path()
    def access(self, path: str, amode: int) -> int:
        if not os.access(path, amode):
            raise PermissionError(errno.EACCES, "Permission denied")
        return 0

    @with_root_path()
    def link(self, target: str, source: str):
        if self.read_only:
            raise PermissionError(errno.EROFS, "Permission denied")
        # Fully resolve the source (following any symlink components) and
        # require the resolved path to stay inside the share, so a symlink
        # cannot make os.link hardlink a file outside root.
        source = os.path.realpath(self.root + source)
        if not _within_root(self.root, source):
            raise OSError(errno.ENOENT, "No such file or directory")
        return os.link(source, target)

    @with_root_path()
    def exists(self, path: str) -> int:
        return os.path.exists(path)

    @with_root_path()
    def get_mtime(self, path: str) -> int:
        return os.path.getmtime(path)

    @with_root_path()
    def get_ctime(self, path: str) -> int:
        return os.path.getctime(path)

    @with_root_path(allow_symlinks=True)
    def getxattr(self, path: str, name: str, position: int = 0) -> bytes:
        """Get extended attributes (including POSIX ACLs)"""
        self.check_xattr(name)
        if os.path.islink(path):
            raise OSError(errno.ENODATA, "No such attribute")
        try:
            return xattr.getxattr(path, name)
        except OSError as e:
            if e.errno == errno.ENOENT:
                raise OSError(errno.ENODATA, "No such attribute") from e
            if e.errno == errno.ENODATA:
                raise OSError(errno.ENODATA, "No such attribute") from e
            raise

    @with_root_path()
    def setxattr(self, path: str, name: str, value: bytes, options: int, position: int = 0) -> int:
        """Set extended attributes (including POSIX ACLs)"""
        if self.read_only:
            raise PermissionError(errno.EROFS, "Permission denied")
        self.check_xattr(name)
        try:
            flags = 0
            if options & 0x1:  # XATTR_CREATE
                flags |= xattr.XATTR_CREATE
            if options & 0x2:  # XATTR_REPLACE
                flags |= xattr.XATTR_REPLACE
            xattr.setxattr(path, name, value, flags)
            return 0
        except OSError as e:
            raise

    @with_root_path()
    def listxattr(self, path: str) -> list:
        """List all extended attributes"""
        try:
            attrs = list(xattr.listxattr(path))
        except OSError as e:
            if e.errno == errno.ENOTSUP:
                return []
            raise
        # Only the POSIX ACLs are served, see check_xattr(). Listing anything
        # else would offer attributes that getxattr() then refuses.
        return [x for x in attrs if x in ACL_XATTRS]

    @with_root_path()
    def removexattr(self, path: str, name: str) -> int:
        """Remove extended attributes"""
        if self.read_only:
            raise PermissionError(errno.EROFS, "Permission denied")
        self.check_xattr(name)
        try:
            xattr.removexattr(path, name)
            return 0
        except OSError as e:
            if e.errno == errno.ENODATA:
                raise OSError(errno.ENODATA, "No such attribute") from e
            raise

    @with_root_path()
    def statfs(self, path: str) -> dict[str, int]:
        stv = os.statvfs(path)
        return {
            key: getattr(stv, key)
            for key in (
                'f_bavail',
                'f_bfree',
                'f_blocks',
                'f_bsize',
                'f_favail',
                'f_ffree',
                'f_files',
                'f_flag',
                'f_frsize',
                'f_namemax',
            )
        }

    def check_protected_names(self, command, command_args):
        """ Keep a client off the files the share needs for itself.

        An encrypted share carries its settings and its key check beside
        the data (otpmecryptfs.conf, otpmecryptfs.keycheck). The node
        writes those two and the node reads them; a client never has to
        touch them, and it must not be able to. Taking the settings away
        makes the share unreadable, and taking the key check away
        removes the one thing that catches a mount with a wrong key.

        A client cannot ask for them by their name through the
        filesystem -- every name it sends is encrypted first, so
        "rm otpmecryptfs.keycheck" in a mount asks for a different name
        altogether. It can ask for them over the protocol, which is
        what this is about: what reaches here is the name on the backing
        store, whoever built the client.

        The diriv of a directory is not one of them. A client writes one
        for every directory it makes and takes it along with the
        directory it removes, so that one is the client's.

        Returns the message to answer with, or None where there is
        nothing to refuse.
        """
        if not self.protected_names:
            return None
        if command not in WRITE_COMMANDS:
            return None
        for path_arg in PATH_ARGS:
            path = command_args.get(path_arg)
            if not path or not isinstance(path, str):
                continue
            if os.path.basename(path) not in self.protected_names:
                continue
            log_msg = _("Refused {command} on a file of the share itself: {path}", log=True)[1]
            log_msg = log_msg.format(command=command, path=path)
            self.logger.warning(log_msg)
            return _("Permission denied.")
        return None

    def process_file_command(self, command, command_args, binary_data=None):
        status = True
        message = self.check_protected_names(command, command_args)
        if message is not None:
            return self.build_response(errno.EACCES, message)
        if command == "exists":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                message = self.exists(path)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "get_mtime":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                message = self.get_mtime(path)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "get_ctime":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                message = self.get_ctime(path)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "access":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                amode = command_args['amode']
            except KeyError:
                status = False
                message = _("Missing amode.")
                return self.build_response(status, message)
            try:
                message = self.access(path, amode)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "create":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                mode = command_args['mode']
            except KeyError:
                status = False
                message = _("Missing mode.")
                return self.build_response(status, message)
            try:
                message = self.create(path, mode)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "getattr":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                message = self.getattr(path)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "link":
            try:
                source = command_args['source']
            except KeyError:
                status = False
                message = _("Missing source.")
                return self.build_response(status, message)
            try:
                target = command_args['target']
            except KeyError:
                status = False
                message = _("Missing target.")
                return self.build_response(status, message)
            try:
                message = self.link(target, source)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "read":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                size = command_args['size']
            except KeyError:
                status = False
                message = _("Missing size.")
                return self.build_response(status, message)
            try:
                offset = command_args['offset']
            except KeyError:
                status = False
                message = _("Missing offset.")
                return self.build_response(status, message)
            try:
                binary_data = self.read(path, size, offset,
                                        **_fh_arg(command_args))
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            else:
                message = _("File data.")
            return self.build_response(status, message, binary_data=binary_data)

        elif command == "readdir":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                message = self.readdir(path)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "readlink":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                message = self.readlink(path)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "rename":
            try:
                old = command_args['old']
            except KeyError:
                status = False
                message = _("Missing old.")
                return self.build_response(status, message)
            try:
                new = command_args['new']
            except KeyError:
                status = False
                message = _("Missing new.")
                return self.build_response(status, message)
            try:
                message = self.rename(old, new)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "statfs":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                message = self.statfs(path)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "symlink":
            try:
                source = command_args['source']
            except KeyError:
                status = False
                message = _("Missing source.")
                return self.build_response(status, message)
            try:
                target = command_args['target']
            except KeyError:
                status = False
                message = _("Missing target.")
                return self.build_response(status, message)
            try:
                message = self.symlink(target, source)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "truncate":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                length = command_args['length']
            except KeyError:
                status = False
                message = _("Missing length.")
                return self.build_response(status, message)
            try:
                message = self.truncate(path, length)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "utimens":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                times = command_args['times']
            except KeyError:
                status = False
                message = _("Missing times.")
                return self.build_response(status, message)
            try:
                message = self.utimens(path, times)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "unlink":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                message = self.unlink(path)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "mkdir":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                mode = command_args['mode']
            except KeyError:
                status = False
                message = _("Missing mode.")
                return self.build_response(status, message)
            try:
                message = self.mkdir(path, mode)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "rmdir":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                message = self.rmdir(path)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "chmod":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                mode = command_args['mode']
            except KeyError:
                status = False
                message = _("Missing mode.")
                return self.build_response(status, message)
            try:
                message = self.chmod(path, mode)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "chown":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                uid = command_args['uid']
            except KeyError:
                status = False
                message = _("Missing uid.")
                return self.build_response(status, message)
            try:
                gid = command_args['gid']
            except KeyError:
                status = False
                message = _("Missing gid.")
                return self.build_response(status, message)
            try:
                message = self.chown(path, uid, gid)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "write":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                offset = command_args['offset']
            except KeyError:
                status = False
                message = _("Missing offset.")
                return self.build_response(status, message)
            try:
                message = self.write(path, binary_data, offset,
                                     **_fh_arg(command_args))
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "open":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                flags = command_args['flags']
            except KeyError:
                status = False
                message = _("Missing flags.")
                return self.build_response(status, message)
            try:
                message = self.open(path, flags)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "fsync":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            datasync = command_args.get('datasync', 0)
            try:
                message = self.fsync(path, datasync, **_fh_arg(command_args))
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "release":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                message = self.release(path, **_fh_arg(command_args))
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "getxattr":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                name = command_args['name']
            except KeyError:
                status = False
                message = _("Missing name.")
                return self.build_response(status, message)
            position = command_args.get('position', 0)
            try:
                binary_data = self.getxattr(path, name, position)
                message = _("Extended attribute data.")
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
                binary_data = None
            return self.build_response(status, message, binary_data=binary_data)

        elif command == "setxattr":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                name = command_args['name']
            except KeyError:
                status = False
                message = _("Missing name.")
                return self.build_response(status, message)
            try:
                value = command_args['value']
            except KeyError:
                status = False
                message = _("Missing value.")
                return self.build_response(status, message)
            try:
                options = command_args['options']
            except KeyError:
                status = False
                message = _("Missing options.")
                return self.build_response(status, message)
            position = command_args.get('position', 0)
            try:
                message = self.setxattr(path, name, value, options, position)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "listxattr":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                message = self.listxattr(path)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        elif command == "removexattr":
            try:
                path = command_args['path']
            except KeyError:
                status = False
                message = _("Missing path.")
                return self.build_response(status, message)
            try:
                name = command_args['name']
            except KeyError:
                status = False
                message = _("Missing name.")
                return self.build_response(status, message)
            try:
                message = self.removexattr(path, name)
            except Exception as e:
                status = getattr(e, 'errno', False)
                message = str(e)
            return self.build_response(status, message)

        else:
            msg = _("Unknown fs command: {command}")
            msg = msg.format(command=command)
            raise UnknownCommand(msg)

    def build_response(self, status, message, binary_data=None, **kwargs):
        """ Build response using msgpack. """
        # Convert status to integer status code
        if status is True:
            status_code = status_codes.OK
        elif status is None:
            status_code = status_codes.ABORT
        elif status is False:
            status_code = status_codes.ERR
        else:
            status_code = int(status)

        # Create response structure.
        response_data = {
            'status_code': status_code,
            'data': message
        }

        # Pack response as JSON. The header below counts bytes, so
        # encode it.
        packed_data = json.dumps(response_data,
                                separators=(',', ':')).encode()

        if binary_data is None:
            binary_data = b''

        # Simple binary header (8 bytes total):
        # - packed_data_length: 4 bytes (>I)
        # - binary_length: 4 bytes (>I)
        header_bytes = struct.pack('>II', len(packed_data), len(binary_data))

        response = b"".join((header_bytes, packed_data, binary_data))
        # Encrypted once the preauth made the keys (protocols/message.py).
        response = wrap_frame(response, cipher=self.session_cipher,
                            label=FS_AAD_LABEL)

        if config.use_api:
            self.last_response = response

        return response

    def decode_request(self, request, cipher=None, **kwargs):
        """ Decode OTPme request using msgpack. """
        request = unwrap_frame(request, cipher=cipher, label=FS_AAD_LABEL)
        # Parse simple binary header (8 bytes total):
        # - packed_data_length: 4 bytes (>I)
        # - binary_length: 4 bytes (>I)
        packed_data_length, binary_length = struct.unpack('>II', request[:8])

        # Extract data sections
        packed_start = 8
        packed_end = packed_start + packed_data_length
        binary_start = packed_end
        binary_end = binary_start + binary_length

        if binary_end > len(request):
            msg = _("Invalid request: shorter than its header says.")
            raise OTPmeException(msg)

        # Extract packed data and binary data
        packed_data = bytes(request[packed_start:packed_end])
        binary_data = bytes(request[binary_start:binary_end])

        try:
            command, command_args = decode_packet(data=packed_data)
        except (TypeError,ValueError) as e:
            # Unpack request from JSON.
            try:
                request_data = json.loads(packed_data)
            except Exception as e:
                msg = _("Failed to decode json request: {error}")
                msg = msg.format(error=e)
                raise OTPmeException(msg) from e
            # Get command and args.
            try:
                command = request_data['command']
            except Exception:
                msg = _("Received invalid request: Command is missing")
                raise OTPmeException(msg) from None
            try:
                command_args = request_data['command_args']
            except Exception:
                msg = _("Received invalid request: Command args missing")
                raise OTPmeException(msg) from None
        return command, command_args, binary_data

    def _close(self):
        pass

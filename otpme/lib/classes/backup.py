# -*- coding: utf-8 -*-
# NOTE: This module was written by claude code!
import os
import stat
import gzip
import zlib
import errno
import fcntl
import shutil
import struct
import sqlite3
import fnmatch
import posix1e
import hashlib
import tempfile
import threading
import collections
import concurrent.futures
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional
import time
from datetime import datetime
from datetime import timedelta
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers.aead import AESSIV
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes as crypto_hashes

# -- Snap-index binary format constants --
# Header: type_id(B) mode(H) uid(I) gid(I) size(Q) ctime(d) mtime(d) atime(d)
_SNAP_HEADER = struct.Struct('>BHIIQddd')
_SNAP_HEADER_SIZE = _SNAP_HEADER.size  # 43 bytes
_SNAP_TYPE_IDS = {
    'file': 0, 'dir': 1, 'symlink': 2, 'hardlink': 3,
    'blockdev': 4, 'chardev': 5, 'fifo': 6, 'socket': 7,
}
_SNAP_ID_TYPES = {v: k for k, v in _SNAP_TYPE_IDS.items()}
# Offset of ctime (double) inside the header: B+H+I+I+Q = 1+2+4+4+8 = 19
_SNAP_CTIME_OFFSET = 19

# Schema version of the snap-index (PRAGMA user_version).
#   0: snapshot membership in a per snapshot entry_ids.gz file
#   1: snapshot membership in the snap_entries table
#   2: extended attributes in the index entry
#   3: chunk IDs are keyed with the repository key, not a plain hash
#   4: the length fields of an entry and the number of chunk IDs are 4
#      bytes, not 2: a file of 2048 chunks (8 GiB) and more did not fit,
#      and the backup broke off. Schema 3 is migrated, see
#      _migrate_snap_schema_4().
_SNAP_SCHEMA_VERSION = 4
# Entries a block of the migration to schema 4 rewrites. Each block is
# one transaction, so the WAL holds no more than that.
_SNAP_MIGRATION_BLOCK = 500000

# Extended attributes the ACL handling covers already.
_ACL_XATTRS = (
                "system.posix_acl_access",
                "system.posix_acl_default",
            )
# How much of an entries extended attributes we are willing to store.
_MAX_XATTR_BYTES = 65536



def _entry_ctime(val):
    """Extract ctime from a binary snap-index entry without full parse."""
    return struct.unpack_from('>d', val, _SNAP_CTIME_OFFSET)[0]


# What a backup to a remote server gets of the snapshot before, see
# BackupServer.next_ctimes(): per path a digest of it and its ctime.
_CTIME_RECORD = struct.Struct('>16sd')
# The ctime of an entry it cannot be read from: no file has it.
_NO_CTIME = -1.0


def _path_digest(key) -> bytes:
    """ The digest of a path (an entry key) in a _CTIME_RECORD. The key
    is the encrypted path already, so this gives nothing away; it is
    only shorter (410 bytes on average on a real repository). """
    if isinstance(key, str):
        key = key.encode()
    return hashlib.blake2b(key, digest_size=16).digest()


def _entry_chunk_hashes(val):
    """Extract the chunk IDs from a binary snap-index entry without full parse."""
    if val[0] != _SNAP_TYPE_IDS['file']:
        return []
    off = _SNAP_HEADER_SIZE
    extra_len = struct.unpack_from('>I', val, off)[0]
    off += 4
    if extra_len < 5:
        return []
    num_hashes, hash_len = struct.unpack_from('>IB', val, off)
    if num_hashes == 0 or hash_len == 0:
        return []
    off += 5
    return [val[off + i:off + i + hash_len].hex()
            for i in range(0, num_hashes * hash_len, hash_len)]


def _entry_v3_to_v4(val):
    """Rewrite a snap-index entry of schema 3 in the format of schema 4.

    Schema 3: header | extra_len(H) | extra | acl_len(H) | acl |
    default_acl_len(H) | default_acl | xattrs_len(I) | xattrs, the extra
    of a file being count(H) hash_len(B) and the chunk IDs. Schema 4 has
    the same with I for each H. An entry of an old snapshot may end
    after the ACL: the fields it lacks come out empty, as the parser
    takes them. One too short to parse stays as it is.
    """
    if len(val) < _SNAP_HEADER_SIZE + 2:
        return val
    off = _SNAP_HEADER_SIZE
    parts = [val[:off]]
    extra_len = struct.unpack_from('>H', val, off)[0]
    off += 2
    extra = val[off:off + extra_len]
    off += extra_len
    if val[0] == _SNAP_TYPE_IDS['file'] and len(extra) >= 3:
        num_hashes, hash_len = struct.unpack_from('>HB', extra)
        extra = struct.pack('>IB', num_hashes, hash_len) + extra[3:]
    parts.append(struct.pack('>I', len(extra)) + extra)
    # ACL and default ACL.
    for _field in range(2):
        if off + 2 <= len(val):
            field_len = struct.unpack_from('>H', val, off)[0]
            off += 2
            parts.append(struct.pack('>I', field_len) + val[off:off + field_len])
            off += field_len
        else:
            parts.append(struct.pack('>I', 0))
    # The extended attributes had 4 bytes already.
    parts.append(val[off:])
    return b''.join(parts)



try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = "Loading module: {module_name}"
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import config

from otpme.lib.exceptions import *

try:
    _
except NameError:
    def _(s, log=False):
        if log:
            return s, s
        return s

try:
    ObjectLocked
except NameError:
    # This module is used without the framework around it: backup_cli.py
    # and tests/999-test_backup.py put a module of their own in place of
    # otpme.lib.exceptions, and that one carries OTPmeException alone --
    # every other name the star import above would bring is then
    # undefined, and a raise of it is a NameError instead of the error it
    # meant to report. So the one exception this module needs besides
    # OTPmeException brings itself, the same way _ does above.
    class ObjectLocked(OTPmeException):
        pass


def normalize_server_fp(fingerprint):
    """ A backup server fingerprint as we keep it: the SHA256 of its
    certificate, 64 hex digits in lower case. Colons and upper case, as
    openssl prints it, are taken as well. Raises OTPmeException for
    anything else. """
    fp = str(fingerprint).strip().replace(":", "").lower()
    if len(fp) != 64 or any(x not in "0123456789abcdef" for x in fp):
        msg = _("Invalid backup host fingerprint: {fingerprint}")
        msg = msg.format(fingerprint=fingerprint)
        raise OTPmeException(msg)
    return fp


def get_server_fp(backupd_conn):
    """ The fingerprint of the certificate the backup server showed on
    this connection. """
    peer_cert = backupd_conn.peer_cert
    if not peer_cert:
        msg = _("Backup server sent no certificate.")
        raise OTPmeException(msg)
    return hashlib.sha256(peer_cert).hexdigest()


def verify_server_fp(backupd_conn, expected_fp, backup_server):
    """ Refuse a backup server whose certificate is not the one we were
    told to trust (backup_host_fp, BACKUP_HOST_FP). The site CA signs
    every host cert, so TLS alone would take any host of the realm for
    the backup server; it would get the repository password and the
    blocks, and could hand back data of its own on a restore. """
    server_fp = get_server_fp(backupd_conn)
    if server_fp != normalize_server_fp(expected_fp):
        msg = _("Wrong backup host fingerprint: {server}: {fingerprint}")
        msg = msg.format(server=backup_server, fingerprint=server_fp)
        raise OTPmeException(msg)
    return True

"""
OTPMe Backup - Deduplicated, encrypted backup with filesystem-native metadata.

Architecture
============

  BackupClient (crypto + file I/O)     BackupServer (storage only)
  ──────────────────────────────────    ──────────────────────────────
   Filesystem read                       get_salt() → bytes
   Metadata collection                   get_key_check() → bytes
   Keyed chunk ID (HMAC)                 block_exists(id) → bool
   zlib compression                      store_block(id, blob)
   AES-GCM encryption                    retrieve_block(id) → blob
   ───── sends encrypted blob ────→      create_snapshot(name)
   ←──── receives encrypted blob ──      write_entry(name, path, meta)
   AES-GCM decryption                    iter_entries(name) → entry...
   zlib decompression                    list_snapshots() → [...]
   File writing + metadata restore       delete_snapshot(name)
                                         gc_orphaned_blocks()

  The server never sees plaintext: it stores blobs the client encrypted and
  never computes a chunk ID itself.  The client in turn leaves the storage
  layout to the server, with one exception -- it reads the ctimes of the
  previous snapshot to find out what changed, see _open_prev_index().

Storage layout
==============

  backup_dir/
  ├── key.salt                   # PBKDF2 salt (600 000 iterations → AES-256 key)
  ├── key.check                  # Blob encrypted with the repository key
  ├── mode                       # Repository mode: "tree" or "pack"
  ├── snap_index.db              # SQLite: entries + snap_entries + snap_meta
  ├── packs/                     # Pack-based encrypted block store
  │   ├── XX/                   #   first 2 hex chars of 6-digit pack ID
  │   │   └── pack-XXXXXX.dat  #   concatenated: 64B chunk ID + 4B len + blob
  │   └── pack_index.db         #   SQLite: chunk ID → (pack_id, offset, length)
  ├── tree/                      # Shared directory tree with all backup entries
  │   ├── etc/                  #   mirrors the original directory structure
  │   │   └── cfg-<snap>        #   files get "-<snap_name>" suffix
  │   └── home/
  │       └── user/
  │           └── doc-<snap>
  └── snapshots/
      └── <name>/
          ├── chunks             # gzip text: one chunk ID per line (GC)
          ├── complete           # Written by finalize_snapshot(), holds the stats
          └── running            # Pidfile, exists while the backup runs

  A non-directory entry has one tree/ file per snapshot, and that file carries
  its filesystem metadata (permissions, ACLs, ownership, timestamps) as actual
  file attributes.  A directory in tree/ is shared by all snapshots, so it can
  not do that: its metadata per snapshot lives in the index.  What is on the
  directory itself is the metadata of the *last* backup, which is what keeps
  the kernel from letting a user into an older snapshot of a directory he lost
  his permissions on.

File content format (tree/ entries)
===================================

  <rel_path>                      ← line 0: original relative path
  <size> <mtime>                  ← line 1 (regular files): decimal size + mtime
  <chunk_id_1>                    ← lines 2+: one chunk ID per line, in order
  <chunk_id_2>
  ...

  A chunk ID is HMAC-SHA256(id_key, plaintext), not a plain hash of the
  plaintext: it is stored in the clear, and a plain hash would let anyone
  with read access confirm whether a known file is in the backup.

  Special entry types use a type marker on line 1:
  SYMLINK, HARDLINK, BLOCKDEV, CHARDEV, FIFO, SOCKET

  A directory has no tree/ entry of its own, so it has no such file: the
  directory itself is the entry, and what it was per snapshot is in the index.

Snapshot deletion & garbage collection
======================================

  1. Read index — for non-dir entries, delete tree/ file (via suffix)
  2. Remove snapshots/<name>/ directory
  3. Clean up empty tree/ directories (bottom-up)
  4. Scan all remaining snapshot chunks files to collect the live chunk IDs
  5. Remove dead IDs from pack index; delete fully empty pack files
  6. Pack-index is updated transactionally

"""

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CHUNK_SIZE     = 4 * 1024 * 1024   # 4 MiB
SALT_SIZE      = 32
KEY_SIZE       = 32                 # AES-256
# The modes a repository can have, see init_repository().
BACKUP_MODES   = ("pack", "tree")
NONCE_SIZE     = 12                 # AES-GCM
# The directories a restore mount goes through after backupd dropped to
# the mount user (OTPmeBackupP1, command "mount"). Set, not left to the
# umask: a daemon gets 0o027 from daemonize, and then no mount user gets
# into the repository at all. The way in can be passed (the repository
# and each snapshot), the snapshots are listed: "/" of a mount is
# snapshots/. What is in the directories keeps its own mode.
REPO_DIR_MODE = 0o711
SNAPSHOTS_DIR_MODE = 0o755
SNAPSHOT_DIR_MODE = 0o711
# The complete marker of a snapshot: the listing of a mount reads its
# numbers (files, sizes, times), which say nothing secret.
COMPLETE_MARKER_MODE = 0o644
# A mount reads the data of a file from the packs (retrieve_block()).
# They hold only what the client encrypted with the key of the
# repository, so who gets to them gets nothing but ciphertext.
PACKS_DIR_MODE = 0o711
PACK_FILE_MODE = 0o644
# The kernel is told to write the active pack to the disk each time this
# much more of it is written, without waiting for it, see
# BackupServer._start_writeback().
PACK_WRITEBACK_BYTES = 32 * 1024 * 1024

KDF_ITERATIONS = 600_000
# zlib 1-9. Level 1 instead of 6: half the CPU of the client and 52
# instead of 44 MiB/s with 43,000 small files of /usr/share/locale, for
# 10.5% more in the packs there (264 instead of 239 MB); the same with
# data compressed already (otpme-host1, 2026-12-13). With large files
# that compress the backup waited for zlib at its end. Only new blocks:
# the level is not stored, a repository holds blocks of either.
COMPRESS_LEVEL = 1
# A block larger than twice this is compressed only if this much of its
# start compresses to less than COMPRESS_PROBE_RATIO of it, see
# BackupClient.encrypt_block().
COMPRESS_PROBE_SIZE = 64 * 1024
COMPRESS_PROBE_RATIO = 0.98
FLAG_RAW       = b'\x00'           # stored uncompressed
FLAG_ZLIB      = b'\x01'           # stored zlib-compressed

# A restore decrypts, decompresses and checks the blocks in a thread,
# while the main thread fetches the next ones (see _RestorePipeline).
# AES-GCM, zlib and the HMAC let go of the GIL, but each thread more takes
# it from the main thread after each TLS record it reads: four threads
# were slower than one, 92 against 104 MiB/s for large files, and none
# at all 70 MiB/s, nothing fetched while decrypting (otpme-host1, 4
# cores, /var/cache/apt, 2026-12-13).
RESTORE_WORKERS = 1
# Files from this size on are written by a thread of their own, smaller
# ones by the main thread. Handing a small file to a thread cost more
# than writing it: 43,000 files of /usr/share/locale came at 48 MiB/s
# written by the main thread, 44 with four writers, 33 with one. A large
# file written by the main thread stops the fetching: 98 MiB/s, 104 with
# a writer (2026-12-13). Where between the two the line is best is not
# measured.
RESTORE_WRITE_THREAD_SIZE = 1024 * 1024
# Blocks fetched and not written yet, at most, by number and by size.
RESTORE_WINDOW = 256
RESTORE_WINDOW_BYTES = 64 * 1024 * 1024
# Blocks asked for in one request (retrieve_blocks()), at most. The
# server stops after RETRIEVE_BLOCKS_BYTES and the rest is asked for
# again.
RETRIEVE_BLOCKS_MAX = 64
RETRIEVE_BLOCKS_BYTES = 16 * 1024 * 1024
# Requests of retrieve_blocks on the connection at once, the one whose
# answer is read included (_RestorePipeline._send()). OTPmeFS reads a
# file in a row with READ_AHEAD_DEPTH = 2 as well.
RETRIEVE_AHEAD = 2
# What a stored block has beside the data, at most: the flag, the nonce
# and the tag of AES-GCM (encrypt_block()).
BLOB_OVERHEAD = len(FLAG_RAW) + NONCE_SIZE + 16
# A backup asks whether blocks are there several at a time
# (blocks_exist()), up to this many, or as many as hold this much data,
# see _BackupSender.
BLOCKS_EXIST_MAX = 256
BLOCKS_EXIST_BYTES = 16 * 1024 * 1024
# Requests of blocks_exist on the connection at once, the one whose answer
# is read included.
BLOCKS_EXIST_AHEAD = 2
# Requests sent and not answered yet, at most, by number and by the size
# of the blocks in them.
BACKUP_AHEAD_MAX = 1024
BACKUP_AHEAD_BYTES = 32 * 1024 * 1024
# The blocks to store and the entries to write go to the server several
# in one request (store_items()), up to this many, or until the blocks
# hold this much. One request for each was half of the time of a backup
# of small files: its JSON, its TLS record, its answer (py-spy,
# 2026-12-13).
STORE_ITEMS_MAX = 256
STORE_ITEMS_BYTES = 4 * 1024 * 1024
# Blocks of this backup already sent to be stored, the last ones: the
# same block twice within what is on its way is sent once.
BACKUP_RECENT_BLOCKS = 4096
# Threads of a backup that hash, compress and encrypt the blocks. The
# HMAC and zlib let other threads run while they work: 3.5 and 3.7 times
# as much with 4 threads as with one (2026-12-13). In one thread they
# were 41% of a backup of large files and 62% of one of small files
# (otpme-host1, py-spy).
BACKUP_WORKERS = 4
# The ID of a block is made by threads of its own, apart from those that
# encrypt: behind the blocks waiting to be compressed it came late, and
# the backup waited for it, a third of the time (py-spy, 2026-12-13). A
# block smaller than BACKUP_HASH_INLINE is hashed right away: handing it
# to a thread takes about 2 us, and below 2 KiB the HMAC does not let
# other threads run. With all blocks below 256 KiB hashed right away,
# that was 15% of a backup of 43,000 small files, in the one thread that
# reads the files (otpme-host1, py-spy, 2026-12-13).
BACKUP_HASH_WORKERS = 2
BACKUP_HASH_INLINE = 4096
# Blocks given to the threads to compress and encrypt and not sent yet,
# at most, by the size of their data.
BACKUP_ENCRYPT_BYTES = 32 * 1024 * 1024

logger = config.logger

# ---------------------------------------------------------------------------
# Crypto helpers (module-level, used by BackupClient)
# ---------------------------------------------------------------------------

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=crypto_hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    key = kdf.derive(password.encode("utf-8"))
    return key


def encrypt_block(key: bytes, plaintext: bytes) -> bytes:
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)


def decrypt_block(key: bytes, blob: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:NONCE_SIZE], blob[NONCE_SIZE:], None)


# ---------------------------------------------------------------------------
# Path encryption (AES-SIV, deterministic)
# ---------------------------------------------------------------------------
# AES-SIV requires a 2×key-size key (256-bit SIV → 512-bit key).
# We derive a separate path-encryption key from the main key via HMAC.

import hmac as _hmac
import base64 as _base64

_PATH_KEY_LABEL = b"otpme-backup-path-encryption-v1"
_ID_KEY_LABEL = b"otpme-backup-chunk-id-v1"


def _derive_path_key(key: bytes) -> bytes:
    """Derive a 64-byte AES-SIV key from the 32-byte main key."""
    # Two HMAC rounds to get 64 bytes (2×32)
    k1 = _hmac.new(key, _PATH_KEY_LABEL + b'\x01', 'sha256').digest()
    k2 = _hmac.new(key, _PATH_KEY_LABEL + b'\x02', 'sha256').digest()
    return k1 + k2


def block_id(id_key: bytes, plaintext: bytes) -> str:
    """ The chunk ID of a plaintext block.

    The formula in one place, because two different things ask it: the
    client, through BackupClient.hash_block(), and the restore mount,
    which has the repository key and no client at all. <id_key> is what
    _derive_id_key() makes of the repository key.
    """
    return _hmac.new(id_key, plaintext, 'sha256').hexdigest()


def _derive_id_key(key: bytes) -> bytes:
    """Derive the chunk ID key from the 32-byte main key.

    Kept apart from the key that encrypts the data: the chunk ID is the one
    thing about a chunk that is stored in the clear, so it must not be
    derivable from anything but the repository key.
    """
    return _hmac.new(key, _ID_KEY_LABEL, 'sha256').digest()


def encrypt_path_component(siv: AESSIV, name: str, parent_ct: bytes) -> str:
    """Encrypt a single path component using AES-SIV with parent ciphertext as AD.

    Returns base64url-encoded ciphertext (filesystem safe, no padding).
    """
    ct = siv.encrypt(name.encode('utf-8'), [parent_ct])
    return _base64.urlsafe_b64encode(ct).rstrip(b'=').decode('ascii')


def encrypt_path(siv: AESSIV, rel_path: str) -> str:
    """Encrypt a full relative path, component by component.

    Each component is encrypted with the parent's ciphertext as associated data.
    Returns encrypted path with '/' separators.
    """
    if not rel_path or rel_path == '.':
        return rel_path
    rel_path = rel_path.strip('/')
    if not rel_path:
        return '.'
    parts = rel_path.split('/')
    enc_parts = []
    parent_ct = b''  # root has empty parent context
    for part in parts:
        enc = encrypt_path_component(siv, part, parent_ct)
        # Use the raw ciphertext (before base64) as AD for child
        padded = enc + '=' * (-len(enc) % 4)
        parent_ct = _base64.urlsafe_b64decode(padded.encode('ascii'))
        enc_parts.append(enc)
    return '/'.join(enc_parts)


# Directories _PathCache keeps. A backup goes depth first, so the
# directories above the current path are always in it.
PATH_CACHE_SIZE = 4096


class _PathCache:
    """ encrypt_path() with the directories kept.

    encrypt_path() encrypts each path from the top, one AES-SIV per
    component, for each file again: the same directories over and over.
    That was 20% of an incremental backup of 406,000 files (py-spy,
    2026-12-12), 39 us per path of /usr; with the directories kept it
    is 5.4 us. The result is the same: AES-SIV is deterministic, and the
    ciphertext of a directory is what its children are encrypted with.

    decrypt() is decrypt_path() the same way, for a restore: 9% of the
    main thread of a restore of 43,000 small files. A directory that is
    kept was authenticated by AES-SIV when it was decrypted, and it is
    the same ciphertext again.

    The lock is for the mount (protocols/client/backup1.py), which
    encrypts with it as well. FUSE runs it with one thread today
    (nothreads=True in fuse.py); the lock costs next to nothing.
    """
    def __init__(self, siv: AESSIV, size: int = None):
        self.siv = siv
        self.size = size or PATH_CACHE_SIZE
        self.lock = threading.Lock()
        # Path of a directory -> (encrypted path, raw ciphertext of its
        # last component), least recently used first.
        self.dirs = collections.OrderedDict()
        # The same for decrypt(): encrypted path of a directory ->
        # (path, raw ciphertext of its last component).
        self.dec_dirs = collections.OrderedDict()

    def _encrypt(self, name: str, parent_ct: bytes):
        ct = self.siv.encrypt(name.encode('utf-8'), [parent_ct])
        enc = _base64.urlsafe_b64encode(ct).rstrip(b'=').decode('ascii')
        return enc, ct

    def _dir(self, path: str):
        """ (encrypted path, ciphertext) of a directory. """
        hit = self.dirs.get(path)
        if hit is not None:
            self.dirs.move_to_end(path)
            return hit
        # Up to the first one that is known, without recursion: a path
        # may have thousands of components.
        missing = [path]
        known = ("", b"")
        while True:
            parent, sep, _name = missing[-1].rpartition('/')
            if not sep:
                break
            hit = self.dirs.get(parent)
            if hit is not None:
                self.dirs.move_to_end(parent)
                known = hit
                break
            missing.append(parent)
        enc_parent, parent_ct = known
        for dir_path in reversed(missing):
            name = dir_path.rpartition('/')[2]
            enc, ct = self._encrypt(name, parent_ct)
            if enc_parent:
                enc = f"{enc_parent}/{enc}"
            self.dirs[dir_path] = (enc, ct)
            enc_parent, parent_ct = enc, ct
        while len(self.dirs) > self.size:
            self.dirs.popitem(last=False)
        return enc_parent, parent_ct

    def encrypt(self, rel_path: str) -> str:
        """ The same as encrypt_path(). """
        if not rel_path or rel_path == '.':
            return rel_path
        rel_path = rel_path.strip('/')
        if not rel_path:
            return '.'
        parent, sep, name = rel_path.rpartition('/')
        if not sep:
            return self._encrypt(name, b'')[0]
        with self.lock:
            enc_parent, parent_ct = self._dir(parent)
        enc = self._encrypt(name, parent_ct)[0]
        return f"{enc_parent}/{enc}"

    def _decrypt(self, enc: str, parent_ct: bytes):
        padded = enc + '=' * (-len(enc) % 4)
        ct = _base64.urlsafe_b64decode(padded.encode('ascii'))
        name = self.siv.decrypt(ct, [parent_ct]).decode('utf-8')
        return name, ct

    def _dec_dir(self, enc_path: str):
        """ (path, ciphertext) of an encrypted directory. """
        hit = self.dec_dirs.get(enc_path)
        if hit is not None:
            self.dec_dirs.move_to_end(enc_path)
            return hit
        missing = [enc_path]
        known = ("", b"")
        while True:
            parent, sep, _name = missing[-1].rpartition('/')
            if not sep:
                break
            hit = self.dec_dirs.get(parent)
            if hit is not None:
                self.dec_dirs.move_to_end(parent)
                known = hit
                break
            missing.append(parent)
        path, parent_ct = known
        for enc_dir in reversed(missing):
            enc = enc_dir.rpartition('/')[2]
            # Raises for one that does not decrypt, and nothing of it
            # is kept then.
            name, ct = self._decrypt(enc, parent_ct)
            if path:
                name = f"{path}/{name}"
            self.dec_dirs[enc_dir] = (name, ct)
            path, parent_ct = name, ct
        while len(self.dec_dirs) > self.size:
            self.dec_dirs.popitem(last=False)
        return path, parent_ct

    def decrypt(self, enc_path: str) -> str:
        """ The same as decrypt_path(). """
        if not enc_path or enc_path == '.':
            return enc_path
        parent, sep, enc = enc_path.rpartition('/')
        if not sep:
            return self._decrypt(enc, b'')[0]
        with self.lock:
            path, parent_ct = self._dec_dir(parent)
        name = self._decrypt(enc, parent_ct)[0]
        return f"{path}/{name}"


def decrypt_path(siv: AESSIV, enc_path: str) -> str:
    """Decrypt a full encrypted relative path, component by component."""
    if not enc_path or enc_path == '.':
        return enc_path
    parts = enc_path.split('/')
    dec_parts = []
    parent_ct = b''
    for part in parts:
        padded = part + '=' * (-len(part) % 4)
        ct = _base64.urlsafe_b64decode(padded.encode('ascii'))
        name = siv.decrypt(ct, [parent_ct]).decode('utf-8')
        parent_ct = ct
        dec_parts.append(name)
    return '/'.join(dec_parts)


# ---------------------------------------------------------------------------
# ACL helpers (module-level, used by BackupClient)
# ---------------------------------------------------------------------------

def normalize_filter_path(path: Optional[str]) -> Optional[str]:
    """ A path in a snapshot the way it is stored: relative to what was
    backed up, without a "/" in front or behind ("etc/otpme"). None for
    the whole snapshot.

    It is looked up by its encrypted form, and "/etc/otpme" encrypts to
    another one than "etc/otpme": a restore or a listing of a path
    written the way paths are written found nothing. """
    if path is None:
        return None
    path = path.strip("/")
    if not path or path == ".":
        return None
    return path

def _format_size(nbytes: int) -> str:
    """Format byte count as human-readable string (e.g. '1.2 GiB')."""
    if nbytes < 1024:
        return f"{nbytes} B"
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        nbytes /= 1024
        if nbytes < 1024 or unit == "TiB":
            return f"{nbytes:.1f} {unit}"


def _format_duration(elapsed: float) -> str:
    """Format seconds as e.g. '1h 02m 03s', '2m 05s' or '4.2s'."""
    hours, rem = divmod(int(elapsed), 3600)
    minutes, seconds = divmod(rem, 60)
    if hours:
        return f"{hours}h {minutes:02d}m {seconds:02d}s"
    if minutes:
        return f"{minutes}m {seconds:02d}s"
    return f"{elapsed:.1f}s"


def _relative(path: str, start: str) -> str:
    """ os.path.relpath(path, start) for a path below <start>.

    relpath() makes both absolute first, with a getcwd() each, for every
    entry: 5 s of an incremental backup of 406,000 files and 6.5% of a
    restore of 43,000 (py-spy, 2026-12-12). A path from _walk() or from
    the snapshot starts with <start> already, and what follows is cut
    off. Only when it is the same as relpath() would give: no empty,
    "." or ".." component; anything else goes to relpath().
    """
    if path == start:
        return "."
    prefix = start if start.endswith("/") else f"{start}/"
    if path.startswith(prefix):
        rest = path[len(prefix):]
        parts = rest.split("/")
        if "" not in parts and "." not in parts and ".." not in parts:
            return rest
    return os.path.relpath(path, start)


def _format_rate(nbytes: int, elapsed: float) -> str:
    """Bytes per second as MiB/s, like the sizes of _format_size()."""
    rate = nbytes / max(elapsed, 0.001) / 1024 ** 2
    return f"{rate:.1f} MiB/s"


# Errors that mean "there is none": no ACL or attribute, or a file
# system that has no ACLs or extended attributes. Any other error of
# reading or setting one raises: stored as "none" or left unsaid, a
# backup or restore lost the permissions of a file without a word.
_NO_ACL_ERRNOS = (errno.ENOTSUP, errno.ENODATA)

def _get_acl_text(path: str) -> Optional[str]:
    """Return the access ACL as text, None if it has none beyond the
    mode bits. Raises OSError if it cannot be read."""
    try:
        acl = posix1e.ACL(file=path)
    except OSError as exc:
        if exc.errno in _NO_ACL_ERRNOS:
            return None
        raise
    # Only return ACL text if it contains extended entries (named user/group/mask).
    # Minimal ACLs (user::, group::, other::) are already covered by mode bits.
    has_extended = any(
        e.tag_type in (posix1e.ACL_USER, posix1e.ACL_GROUP, posix1e.ACL_MASK)
        for e in acl
    )
    if not has_extended:
        return None
    return acl.to_any_text(options=posix1e.TEXT_NUMERIC_IDS).decode()

def _read_tree_acl(path: str) -> Optional[str]:
    """The ACL of a tree/ entry of the repository (tree mode), for a
    restore or a mount. One that cannot be read is said in the log of
    the backup server: there is no way to hand it to the client."""
    try:
        return _get_acl_text(path)
    except OSError as exc:
        logger.warning("Failed to read the ACL of %s: %s", path, exc)
        return None

def _set_acl_text(path: str, acl_text: str) -> None:
    """Apply an access ACL. Raises OSError if it cannot be set."""
    acl = posix1e.ACL(text=acl_text)
    # Skip minimal ACLs — they only have user::, group::, other::
    # and are already covered by chmod. Applying them can cause EINVAL.
    has_extended = any(
        e.tag_type in (posix1e.ACL_USER, posix1e.ACL_GROUP, posix1e.ACL_MASK)
        for e in acl
    )
    if not has_extended:
        return
    acl.applyto(path)

def _get_xattrs(path: str) -> Optional[dict]:
    """Read the extended attributes of an entry.

    Without the POSIX ACLs, which are stored as text of their own.  Symlinks
    are not followed: we back up the link, not what it points at.  Returns
    None if there is nothing to store.

    The values are hex, like the chunk hashes: a meta dict travels to a
    remote backupd as JSON, which has no way to carry raw bytes.  An
    attribute like security.capability -- what /usr/bin/ping has instead of
    a setuid bit -- is binary.
    """
    try:
        names = os.listxattr(path, follow_symlinks=False)
    except OSError as exc:
        if exc.errno in _NO_ACL_ERRNOS:
            return None
        raise
    xattrs = {}
    total = 0
    for x_name in names:
        if x_name in _ACL_XATTRS:
            continue
        try:
            value = os.getxattr(path, x_name, follow_symlinks=False)
        except OSError as exc:
            if exc.errno == errno.ENODATA:
                # Removed since listxattr().
                continue
            raise
        total += len(x_name) + len(value)
        if total > _MAX_XATTR_BYTES:
            logger.warning("Extended attributes exceed %d bytes, storing "
                        "only what fits: %s", _MAX_XATTR_BYTES, path)
            break
        xattrs[x_name] = value.hex()
    if not xattrs:
        return None
    return xattrs

def _set_xattrs(path: str, xattrs: dict) -> None:
    """Apply extended attributes to a restored entry.

    Values are hex, see _get_xattrs().  Has to run after chown(): that drops
    security.capability.

    Sets all it can, then raises OSError naming those it could not set.
    """
    failed = []
    for x_name in sorted(xattrs):
        try:
            value = bytes.fromhex(xattrs[x_name])
        except ValueError as exc:
            logger.warning("Invalid extended attribute %s on %s: %s",
                        x_name, path, exc)
            continue
        try:
            os.setxattr(path, x_name, value, follow_symlinks=False)
        except OSError as exc:
            failed.append(f"{x_name}: {exc.strerror}")
    if failed:
        raise OSError(", ".join(failed))

def _pack_xattrs(xattrs: Optional[dict]) -> bytes:
    """Serialise extended attributes: name_len(2) name value_len(4) value."""
    if not xattrs:
        return b''
    parts = []
    for x_name in sorted(xattrs):
        name = x_name.encode('utf-8')
        try:
            value = bytes.fromhex(xattrs[x_name])
        except ValueError as exc:
            logger.warning("Invalid extended attribute %s: %s", x_name, exc)
            continue
        parts.append(struct.pack('>H', len(name)))
        parts.append(name)
        parts.append(struct.pack('>I', len(value)))
        parts.append(value)
    return b''.join(parts)

def _unpack_xattrs(raw: bytes) -> Optional[dict]:
    """Parse what _pack_xattrs() wrote. Returns None if there are none."""
    if not raw:
        return None
    xattrs = {}
    off = 0
    try:
        while off < len(raw):
            name_len = struct.unpack_from('>H', raw, off)[0]
            off += 2
            name = raw[off:off + name_len].decode('utf-8')
            off += name_len
            value_len = struct.unpack_from('>I', raw, off)[0]
            off += 4
            xattrs[name] = raw[off:off + value_len].hex()
            off += value_len
    except (struct.error, IndexError, UnicodeDecodeError) as exc:
        logger.warning("Truncated extended attributes in index entry: %s", exc)
    if not xattrs:
        return None
    return xattrs

def _remove_acl(path: str, default: bool = False) -> None:
    """Drop an extended ACL, leaving the mode bits alone.

    An entry that lost its ACL must not keep the one of the previous backup.
    chmod only recalculates the mask, so a leftover named entry becomes
    effective again as soon as the new mode carries group permissions -- the
    user we just took the ACL away from would still get in.
    """
    if default:
        xattr_name = "system.posix_acl_default"
    else:
        xattr_name = "system.posix_acl_access"
    try:
        os.removexattr(path, xattr_name)
    except OSError as exc:
        if exc.errno in _NO_ACL_ERRNOS:
            # There was none to begin with.
            return
        # The old ACL is still there.
        raise

def _get_default_acl_text(path: str) -> Optional[str]:
    """Return the default ACL of a directory as single-line text.

    Only directories have one and it grants no access itself: it is the
    template new entries below the directory inherit.  A minimal default ACL
    is kept as well -- unlike the access ACL it is not implied by the mode
    bits, so dropping it would change what gets inherited.  Returns None if
    there is no default ACL. Raises OSError if it cannot be read.
    """
    try:
        acl = posix1e.ACL(filedef=path)
    except OSError as exc:
        if exc.errno in _NO_ACL_ERRNOS:
            return None
        raise
    if not acl.valid():
        return None
    return acl.to_any_text(separator=b",",
                        options=posix1e.TEXT_NUMERIC_IDS).decode()

def _set_default_acl_text(path: str, acl_text: str) -> None:
    """Apply a default ACL (directories only). Raises OSError if it
    cannot be set."""
    acl = posix1e.ACL(text=acl_text)
    acl.applyto(path, posix1e.ACL_TYPE_DEFAULT)

# ---------------------------------------------------------------------------
# Directory walk (sorted, symlink-safe)
# ---------------------------------------------------------------------------

def _walk(path: str, excluded_dirs=None, errors=None):
    """Yield (full_path, lstat_result) depth-first, directories before contents.

    excluded_dirs: if provided, a *mutable* list of absolute directory path
    prefixes (with trailing /).  The caller appends to this list between
    iterations; directories are not scanned until their turn comes, so
    newly-added exclusions take effect immediately.

    errors: if provided, a list that gets (path, reason) of every path
    that could not be read. A path that is gone is not one: a file that
    was removed while the walk ran is not missing from the backup.

    Two-phase approach: directories are first yielded, then pushed as
    "pending scan" markers.  On the next pop the children are scanned,
    giving the caller a chance to add exclusions in between.
    """
    _SCAN = object()  # sentinel: "scan this directory"
    stack = [path]
    while stack:
        current = stack.pop()

        # Phase 2: scan a directory that was already yielded.
        if isinstance(current, tuple) and current[0] is _SCAN:
            dir_path = current[1]
            # Check exclusion (caller may have added it after yield).
            if excluded_dirs:
                abs_prefix = dir_path.rstrip("/") + "/"
                if any(abs_prefix.startswith(d) for d in excluded_dirs):
                    continue
            try:
                children = sorted(os.scandir(dir_path),
                                  key=lambda e: e.name, reverse=True)
            except FileNotFoundError:
                logger.debug("Gone before it was scanned: %s", dir_path)
                continue
            except OSError as exc:
                logger.warning("Cannot scan %s: %s", dir_path, exc)
                if errors is not None:
                    errors.append((dir_path, str(exc)))
                continue
            for child in children:
                stack.append(child.path)
            continue

        # Phase 1: stat + yield.
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            logger.debug("Gone before it was read: %s", current)
            continue
        except OSError as exc:
            logger.warning("Cannot stat %s: %s", current, exc)
            if errors is not None:
                errors.append((current, str(exc)))
            continue
        yield current, st
        if stat.S_ISDIR(st.st_mode):
            # Push scan marker; will be processed on next pop.
            stack.append((_SCAN, current))


# ---------------------------------------------------------------------------
# BackupServer — storage only, no crypto
# ---------------------------------------------------------------------------

class BackupServer:
    """Manages the backup storage: packs/, tree/, snapshots/, the snap-index
    and the repository key material.

    The server never sees plaintext data.  It stores and retrieves
    pre-encrypted blobs identified by a chunk ID the client computes with
    the repository key, and it never computes one itself.
    """

    def __init__(self, backup_dir: str):
        self.root          = Path(backup_dir)
        self.packs_dir     = self.root / "packs"
        self.tree_dir      = self.root / "tree"
        self.snapshots_dir = self.root / "snapshots"
        self.salt_file     = self.root / "key.salt"
        self.key_check_file = self.root / "key.check"
        self.mode_file     = self.root / "mode"
        self.mode          = None  # loaded by _load_mode()
        # The snapshot we are filling, set by create_snapshot() and
        # cleared by finalize_snapshot(). It is the only one the writing
        # methods below accept, so nothing can be written to a snapshot
        # that is finished, nor to the one somebody else is filling: we
        # are made per connection, and create_snapshot() refuses a name
        # that is already there.
        self.snapshot      = None
        self.file_count    = 0
        self.inode_count   = 0
        self._lock_fd      = None
        self._lock_count   = 0
        # Called now and then while something long is running, so
        # whoever asked for it learns that we are still at it. Set by
        # the protocol handler, see _progress().
        self.progress = None
        # Pack-file state
        self._pack_db           = None  # sqlite3.Connection for pack index
        self._active_pack_fd    = None
        self._active_pack_id    = None
        self._active_pack_size  = 0
        # Where the active pack was last given to the kernel to write,
        # see _start_writeback().
        self._writeback_from    = 0
        self._max_pack_size     = 512 * 1024 * 1024  # 512 MiB
        self._commit_interval = 100000  # commit every N puts
        self._pack_puts_since_commit = 0
        self._snap_puts_since_commit = 0
        # Shared snap-index SQLite (single DB for all snapshots)
        self._snap_db           = None  # sqlite3.Connection
        self._snap_db_readonly  = False # True if opened with mode=ro
        self._snap_id_cache     = {}    # snap_name -> snap_id
        self._active_snap_id    = None  # snap_id of current write session
        self._active_snap_name  = None  # name of current write session
        self._snap_puts_since_commit = 0
        self._chunks_gz         = None  # streaming gzip writer for chunks file
        # Entry cursor state (for chunked iteration)
        self._entry_cursor_cur  = None
        self._entry_cursor_results = None
        self._entry_cursor_snap = None
        self._entry_cursor_snap_id = None
        self._entry_cursor_filter = None
        self._entry_cursor_full = None

    # -- repository locking --

    def lock_repo(self) -> None:
        """Acquire an exclusive lock on the repository (reentrant).

        Uses fcntl.flock on a lockfile — automatically released when
        the file descriptor is closed or the process dies.

        Raises ObjectLocked if the repository is locked by another
        process. Its own exception type and not a RuntimeError like the
        rest in here, because the callers act on it: a backup that finds
        the repository taken is not a failed backup, it is one to try
        again later (BackupDaemon.start_backup()), and the server
        protocol gives it its own status code so a client can tell.
        """
        if self._lock_count > 0:
            self._lock_count += 1
            return
        self.root.mkdir(parents=True, exist_ok=True)
        lock_path = self.root / ".lock"
        fd = open(lock_path, "w")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, IOError) as err:
            fd.close()
            msg = _("Backup repository is locked by another process.")
            raise ObjectLocked(msg) from err
        fd.write(str(os.getpid()) + "\n")
        fd.flush()
        self._lock_fd = fd
        self._lock_count = 1
        self._load_mode()
        self._open_pack_db()
        self._recover_pack()

    def unlock_repo(self) -> None:
        """Release the repository lock (reentrant)."""
        if self._lock_count > 1:
            self._lock_count -= 1
            return
        try:
            # A failed sync gives up the index changes and raises, see
            # _sync_active_pack(). The lock is released all the same.
            self._seal_active_pack()
            self._close_pack_db()
        finally:
            if self._lock_fd is not None:
                try:
                    fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
                    self._lock_fd.close()
                except (OSError, IOError):
                    pass
                self._lock_fd = None
            self._lock_count = 0

    def _load_mode(self):
        """Read repository mode from mode file, default to 'pack'."""
        if self.mode_file.exists():
            self.mode = self.mode_file.read_text().strip()
        else:
            self.mode = "pack"

    def get_mode(self) -> str:
        """Return the repository mode ('tree' or 'pack')."""
        if self.mode is None:
            self._load_mode()
        return self.mode

    # One entry of one snapshot, by path. The join keeps this an indexed
    # lookup instead of a membership test against the whole snapshot.
    _SNAP_GET_SQL = ("SELECT e.value FROM entries e "
                    "JOIN snap_entries se ON se.entry_id = e.entry_id "
                    "WHERE e.key = ? AND se.snap_id = ? "
                    "ORDER BY e.entry_id DESC LIMIT 1")
    # The ctime of each entry of a snapshot, see next_ctimes(). By
    # entry_id, the order of the primary key of snap_entries: by path,
    # as _SNAP_ITER_SQL has it, SQLite sorted all rows of the snapshot
    # in a temporary B-tree before it gave the first one -- 4.8 GB for
    # the 14.5 million paths of a node backup (2026-12-12).
    _SNAP_CTIMES_SQL = ("SELECT e.key, "
                    f"substr(e.value, {_SNAP_CTIME_OFFSET + 1}, 8) "
                    "FROM snap_entries se "
                    "JOIN entries e ON e.entry_id = se.entry_id "
                    "WHERE se.snap_id = ? "
                    "ORDER BY se.entry_id")

    def _connect_snap_db_ro(self) -> sqlite3.Connection:
        """Open a read-only connection to the snap-index.

        For the callers that only read and have no session open. Read-only
        because they also run where we may not write the repository, e.g. on
        a restore mount. Returns None if there is no index yet.
        """
        db_path = self._snap_index_db_path()
        if not os.path.exists(db_path):
            return None
        return sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)

    def _snap_index_get(self, snap_name: str, rel_path: str) -> bytes:
        """Look up a single entry from snap-index SQLite. Returns entry_data or None."""
        snap_id = self._resolve_snap_id(snap_name)
        if snap_id == 0:
            return None
        db = self._snap_db
        if db is None:
            db = self._connect_snap_db_ro()
            if db is None:
                return None
            try:
                row = db.execute(self._SNAP_GET_SQL, (rel_path, snap_id)).fetchone()
            finally:
                db.close()
        else:
            row = db.execute(self._SNAP_GET_SQL, (rel_path, snap_id)).fetchone()
        if row is None:
            return None
        return row[0]

    def _snap_index_get_parsed(self, snap_name: str, rel_path: str) -> dict:
        """Look up a single entry and return parsed dict, or None."""
        val = self._snap_index_get(snap_name, rel_path)
        if val is None:
            return None
        return self._parse_index_entry(val)

    def init_repository(self, mode=None):
        """Create the backup directory structure if it doesn't exist."""
        self.root.mkdir(parents=True, exist_ok=True)
        if not self.mode_file.exists() and mode:
            self.mode_file.write_text(mode)
        self._load_mode()
        self.packs_dir.mkdir(exist_ok=True)
        if self.mode != "pack":
            self.tree_dir.mkdir(exist_ok=True)
        self.snapshots_dir.mkdir(exist_ok=True)
        self.set_mount_modes()

    def set_mount_modes(self):
        """ Give the repository, its snapshots and its packs the modes a
        restore mount needs, see REPO_DIR_MODE and PACKS_DIR_MODE. Also
        for a repository made before, with the modes of the umask. Runs
        whenever a repository is opened, so it only changes what is not
        right yet. """
        def set_mode(path, mode):
            if path.is_symlink():
                return
            if stat.S_IMODE(path.stat().st_mode) != mode:
                os.chmod(path, mode)
        if self.root.is_dir():
            set_mode(self.root, REPO_DIR_MODE)
        if self.packs_dir.is_dir():
            set_mode(self.packs_dir, PACKS_DIR_MODE)
            for bucket_dir in self.packs_dir.iterdir():
                if not bucket_dir.is_dir() or bucket_dir.is_symlink():
                    continue
                set_mode(bucket_dir, PACKS_DIR_MODE)
                for pack_file in bucket_dir.iterdir():
                    if pack_file.name.startswith("pack-") \
                    and pack_file.name.endswith(".dat") \
                    and pack_file.is_file():
                        set_mode(pack_file, PACK_FILE_MODE)
        if not self.snapshots_dir.is_dir():
            return
        set_mode(self.snapshots_dir, SNAPSHOTS_DIR_MODE)
        for x_dir in self.snapshots_dir.iterdir():
            if x_dir.is_dir() and not x_dir.is_symlink():
                set_mode(x_dir, SNAPSHOT_DIR_MODE)
                marker = x_dir / "complete"
                if marker.is_file():
                    set_mode(marker, COMPLETE_MARKER_MODE)

    # -- salt management --

    def get_salt(self) -> bytes:
        """Return the key salt, creating it on first access."""
        if self.salt_file.exists():
            return self.salt_file.read_bytes()
        self.init_repository()
        salt = os.urandom(SALT_SIZE)
        self.salt_file.write_bytes(salt)
        self.salt_file.chmod(0o600)
        return salt

    def get_key_check(self) -> bytes:
        """Return the key check blob, or b'' if the repository has none."""
        if self.key_check_file.exists():
            return self.key_check_file.read_bytes()
        return b''

    def set_key_check(self, blob: bytes) -> None:
        """Store the key check blob of a repository that has none yet.

        Written once and never replaced. Letting it be overwritten would mean
        the first backup with a wrong key simply takes the repository over,
        which is the very thing the check exists to prevent.
        """
        if self.key_check_file.exists():
            msg = _("Repository already has a key check.")
            raise OTPmeException(msg)
        self.init_repository()
        self.key_check_file.write_bytes(blob)
        self.key_check_file.chmod(0o600)

    # -- pack-file helpers --

    def _pack_path(self, pack_id: int) -> Path:
        bucket = f"{pack_id:06x}"[:2]
        return self.packs_dir / bucket / f"pack-{pack_id:06x}.dat"

    def _next_pack_id(self) -> int:
        """Determine the next pack ID from existing pack files."""
        max_id = -1
        if self.packs_dir.exists():
            for bucket_dir in self.packs_dir.iterdir():
                if not bucket_dir.is_dir():
                    continue
                for pack_file in bucket_dir.iterdir():
                    name = pack_file.name
                    if name.startswith("pack-") and name.endswith(".dat"):
                        try:
                            pid = int(name[5:-4], 16)
                            if pid > max_id:
                                max_id = pid
                        except ValueError:
                            pass
        return max_id + 1

    def _ensure_active_pack(self) -> None:
        """Open or rotate the active pack file."""
        if self._active_pack_fd is not None:
            if self._active_pack_size >= self._max_pack_size:
                self._rotate_pack()
            return
        # Open a new pack
        if self._active_pack_id is None:
            self._active_pack_id = self._next_pack_id()
        p = self._pack_path(self._active_pack_id)
        p.parent.mkdir(parents=True, exist_ok=True)
        # A restore mount reads from here, see PACKS_DIR_MODE.
        os.chmod(self.packs_dir, PACKS_DIR_MODE)
        os.chmod(p.parent, PACKS_DIR_MODE)
        # Resume existing pack if it was left from a previous session
        if p.exists():
            self._active_pack_size = p.stat().st_size
        else:
            self._active_pack_size = 0
            self.inode_count += 1
        self._writeback_from = self._active_pack_size
        self._active_pack_fd = open(p, 'ab')
        os.chmod(p, PACK_FILE_MODE)

    def _start_writeback(self) -> None:
        """ Have the kernel write what was written to the active pack
        since the last time, and not wait for it.

        Left alone, the kernel starts writing only when 10% of the memory
        is not written yet (vm.dirty_background_ratio): 600 MB on a
        backup server with 6 GB, more than the 512 MiB of a pack. The
        fsync() when a pack was full (_rotate_pack()) wrote all of it then,
        and backupd read nothing from the client for 1.5 to 2 s, three
        times in a backup of 1.6 GiB: 72 MiB/s on a link of 111
        (otpme-bserver1, ss, 2026-12-13).

        POSIX_FADV_DONTNEED starts writing the pages and drops them from
        the cache once written, as PostgreSQL does where it has no
        sync_file_range(), which Python lacks. A backup server does not
        read back what it just wrote. Only a hint: the fsync() before
        each commit of the index stays, and says whether it reached the
        disk.
        """
        start = self._writeback_from
        self._writeback_from = self._active_pack_size
        if not hasattr(os, "posix_fadvise"):
            return
        try:
            self._active_pack_fd.flush()
            os.posix_fadvise(self._active_pack_fd.fileno(), start,
                            self._active_pack_size - start,
                            os.POSIX_FADV_DONTNEED)
        except OSError as e:
            logger.debug("Failed to start writing pack %06x: %s",
                        self._active_pack_id, e)

    def _rotate_pack(self) -> None:
        """Close the active pack and open a new one."""
        # Synced like any other: the next commit of the index names the
        # last blocks of this pack too, and the sync before it is only
        # for the new one.
        self._seal_active_pack()
        self._active_pack_id += 1
        self._active_pack_size = 0
        self._ensure_active_pack()

    def _sync_active_pack(self) -> None:
        """Get the active pack down to the disk, before an index that
        names what is in it is committed: flush() and close() hand the
        bytes to the kernel and no further.

        A sync that fails is not retried and not passed over. After an
        I/O error Linux may drop the pages it could not write, and the
        next fsync() says all is well. So everything since the last
        commit is given up (_abandon_pack_writes()) and the error goes
        to the caller: no index and no "complete" marker may say these
        blocks are there.
        """
        try:
            self._active_pack_fd.flush()
            os.fsync(self._active_pack_fd.fileno())
        except OSError as e:
            logger.error("Failed to sync pack %06x: %s",
                        self._active_pack_id, e)
            self._abandon_pack_writes()
            raise

    def _abandon_pack_writes(self) -> None:
        """Give up what was written since the last commit of the pack
        index: roll the index back and close it without a commit marker,
        and close the pack. What is in the pack beyond the last commit
        is found by _recover_pack() the next time the index is opened.
        The next block goes to a new pack."""
        pack_fd = self._active_pack_fd
        self._active_pack_fd = None
        if pack_fd is not None:
            try:
                pack_fd.close()
            except OSError:
                pass
        if self._pack_db is not None:
            try:
                self._pack_db.rollback()
                self._pack_db.close()
            except sqlite3.Error:
                pass
            self._pack_db = None
        self._active_pack_id = None
        self._active_pack_size = 0
        self._pack_puts_since_commit = 0

    def _seal_active_pack(self) -> None:
        """Sync and close the active pack file. Raises if the sync
        fails, see _sync_active_pack()."""
        if self._active_pack_fd is None:
            return
        self._sync_active_pack()
        self._active_pack_fd.close()
        self._active_pack_fd = None

    def _recover_pack(self) -> int:
        """Check for uncommitted pack data after a crash and recover it.

        Compares the committed pack state (stored in pack_meta) with the
        actual pack files.  Recovers entries beyond the committed size.

        Returns the number of recovered entries.
        """
        row = self._pack_db.execute(
            "SELECT value FROM pack_meta WHERE key='last_commit'").fetchone()
        if row is None:
            return 0
        committed_pid, committed_size = struct.unpack('>IQ', row[0])

        # Collect all pack files with id >= committed pack, sorted by id.
        packs_to_check = []
        if self.packs_dir.exists():
            for bucket_dir in self.packs_dir.iterdir():
                if not bucket_dir.is_dir():
                    continue
                for pack_file in bucket_dir.iterdir():
                    name = pack_file.name
                    if name.startswith("pack-") and name.endswith(".dat"):
                        try:
                            pid = int(name[5:-4], 16)
                        except ValueError:
                            continue
                        if pid >= committed_pid:
                            packs_to_check.append((pid, pack_file))
        packs_to_check.sort()

        if not packs_to_check:
            return 0

        first_pid, first_path = packs_to_check[0]
        if len(packs_to_check) == 1 and first_pid == committed_pid:
            # Only when the two agree exactly. A pack that is *shorter*
            # than the committed index used to leave through here, and
            # that is the worse of the two drifts: the index then names
            # blocks whose bytes never reached the disk, block_exists()
            # keeps saying yes for them, and the next backup dedups
            # against them instead of writing them again -- so the new
            # snapshot inherits the hole. The loop below takes those
            # entries out.
            if first_path.stat().st_size == committed_size:
                return 0

        recovered = 0
        # Index entries of blocks that did not make it to disk, see
        # below. Counted because the commit at the end has to happen for
        # them too, not only for what was recovered.
        removed = 0
        last_pid = committed_pid
        last_offset = committed_size
        for pid, pack_path in packs_to_check:
            file_size = pack_path.stat().st_size
            start = committed_size if pid == committed_pid else 0
            offset = start
            with open(pack_path, 'rb') as f:
                if start > 0:
                    f.seek(start)
                while offset + 68 <= file_size:
                    header = f.read(68)
                    if len(header) < 68:
                        break
                    h_hex = header[:64].decode('ascii')
                    blob_len = struct.unpack('>I', header[64:68])[0]
                    if offset + 68 + blob_len > file_size:
                        logger.warning(
                            "Truncated entry in pack %06x at "
                            "offset %d, truncating pack file.",
                            pid, offset)
                        break
                    f.seek(blob_len, 1)
                    self._pack_db.execute(
                        "INSERT OR IGNORE INTO pack_index (hash, pack_id, offset, length) "
                        "VALUES (?, ?, ?, ?)",
                        (h_hex, pid, offset, blob_len))
                    recovered += 1
                    offset += 68 + blob_len
            if offset < file_size:
                with open(pack_path, 'r+b') as trunc_f:
                    trunc_f.truncate(offset)
                pack_end = offset
            else:
                # Nothing was scanned because the pack is shorter than
                # the committed index, or the scan read it to the end.
                pack_end = file_size
            # Index entries that describe bytes this pack does not have,
            # whichever way the two drifted apart: a tail that never
            # reached the disk leaves the pack short, a record torn in
            # half leaves it longer than its last whole one. Both ways
            # the entry has to go -- block_exists() would keep saying
            # yes, retrieve_block() would read nothing, and the next
            # backup would dedup against it and pass the hole on. This
            # function only ever added entries (INSERT OR IGNORE), so
            # nothing took them out.
            cursor = self._pack_db.execute(
                "DELETE FROM pack_index WHERE pack_id=? AND offset+68+length>?",
                (pid, pack_end))
            if cursor.rowcount > 0:
                removed += cursor.rowcount
                logger.warning("Removed %d index entries of blocks that are "
                            "not in pack %06x.", cursor.rowcount, pid)
            last_pid = pid
            last_offset = pack_end

        if recovered or removed:
            self._pack_db.execute(
                "INSERT OR REPLACE INTO pack_meta (key, value) VALUES (?, ?)",
                ('last_commit', struct.pack('>IQ', last_pid, last_offset)))
            self._pack_db.commit()
            logger.info("Recovered %d entries from %d pack(s).",
                        recovered, len(packs_to_check))
        return recovered

    # -- pack index (SQLite) --

    def _pack_index_path(self) -> str:
        """Return path for the pack index SQLite database."""
        return str(self.packs_dir / "pack_index.db")

    def _open_pack_db(self) -> None:
        """Open the pack-index SQLite database."""
        if self._pack_db is not None:
            return
        self.packs_dir.mkdir(parents=True, exist_ok=True)
        path = self._pack_index_path()
        db = sqlite3.connect(path)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=NORMAL")
        db.execute("PRAGMA cache_size=-65536")
        db.execute("""CREATE TABLE IF NOT EXISTS pack_index (
            hash TEXT PRIMARY KEY,
            pack_id INTEGER NOT NULL,
            offset INTEGER NOT NULL,
            length INTEGER NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS pack_meta (
            key TEXT PRIMARY KEY,
            value BLOB NOT NULL)""")
        db.execute("BEGIN")
        self._pack_db = db

    def _close_pack_db(self) -> None:
        """Commit and close the pack-index SQLite database."""
        if self._pack_db is not None:
            # Write commit marker
            if self._active_pack_id is not None:
                self._pack_db.execute(
                    "INSERT OR REPLACE INTO pack_meta (key, value) VALUES (?, ?)",
                    ('last_commit', struct.pack('>IQ', self._active_pack_id,
                                                self._active_pack_size)))
            self._pack_db.commit()
            self._pack_db.close()
            self._pack_db = None

    def load_pack_index(self) -> None:
        """Open the pack-index SQLite database."""
        self._open_pack_db()

    # -- block operations (pack-based) --

    def block_exists(self, h: str) -> bool:
        row = self._pack_db.execute(
            "SELECT 1 FROM pack_index WHERE hash=?", (h,)).fetchone()
        return row is not None

    def blocks_exist(self, hashes) -> list:
        """ block_exists() of each of <hashes>, for a backup (see
        _BackupSender). """
        if len(hashes) > BLOCKS_EXIST_MAX:
            msg = _("Too many blocks asked for: {count}, {max} at most")
            msg = msg.format(count=len(hashes), max=BLOCKS_EXIST_MAX)
            raise OTPmeException(msg)
        return [self.block_exists(h) for h in hashes]

    def store_items(self, snap_name, items, data) -> None:
        """ store_block() and write_entry() of a backup, several in one
        request (see _BackupSender), in their order. <items> are
        ["block", h, length], whose blob is the next <length> bytes of
        <data>, and ["entry", path, metadata]. All of it is checked before
        anything is stored. """
        def invalid(error):
            msg = _("Invalid store_items request: {error}")
            return OTPmeException(msg.format(error=error))
        if not isinstance(items, list) or len(items) > STORE_ITEMS_MAX:
            raise invalid(f"not a list of at most {STORE_ITEMS_MAX} items")
        size = 0
        for item in items:
            if not isinstance(item, list) or len(item) != 3:
                raise invalid(f"item {str(item)[:100]}")
            if item[0] == "block":
                if not isinstance(item[2], int) or item[2] < 0:
                    raise invalid(f"length {item[2]!r}")
                size += item[2]
            elif item[0] == "entry":
                if not isinstance(item[1], str) or not isinstance(item[2], dict):
                    raise invalid(f"entry {str(item[1])[:100]}")
                if not isinstance(snap_name, str):
                    raise invalid("no snapshot")
            else:
                raise invalid(f"kind {str(item[0])[:20]}")
        if size != len(data):
            raise invalid(f"{len(data)} bytes for blocks of {size}")
        view = memoryview(data)
        offset = 0
        for kind, x, y in items:
            if kind == "block":
                # Not copied: store_block() writes it with the header.
                self.store_block(x, view[offset:offset + y])
                offset += y
            else:
                self.write_entry(snap_name, x, y)

    @staticmethod
    def _is_valid_block_hash(h) -> bool:
        """A chunk ID is a 64-char lowercase hex digest.

        The on-disk pack format hard-codes a 64-byte ID field (store
        writes h + 4-byte length + blob; retrieve seeks offset + 68), so
        a client-supplied h of any other length silently desyncs the
        pack accounting and misaligns later retrieves. Reject anything
        that is not exactly 64 hex chars.
        """
        return (isinstance(h, str)
                and len(h) == 64
                and all(c in "0123456789abcdef" for c in h))

    def store_block(self, h: str, blob: bytes) -> None:
        """Append a pre-encrypted blob to the active pack file."""
        if not self._is_valid_block_hash(h):
            raise OTPmeException(f"Invalid block hash: {h!r}")
        if self.block_exists(h):
            return  # dedup
        self._ensure_active_pack()
        offset = self._active_pack_size
        hash_bytes = h.encode('ascii')
        length_bytes = struct.pack('>I', len(blob))
        self._active_pack_fd.write(hash_bytes + length_bytes + blob)
        self._active_pack_size += 64 + 4 + len(blob)
        if self._active_pack_size - self._writeback_from >= PACK_WRITEBACK_BYTES:
            self._start_writeback()
        self._pack_db.execute(
            "INSERT OR IGNORE INTO pack_index (hash, pack_id, offset, length) "
            "VALUES (?, ?, ?, ?)",
            (h, self._active_pack_id, offset, len(blob)))
        self._pack_puts_since_commit += 1
        if self._pack_puts_since_commit >= self._commit_interval:
            # The data before the index that describes it, and really
            # before: flush() only moves it from this process into the
            # kernel, so a power cut left the committed index pointing
            # at a pack whose tail never reached the disk. The index
            # must not become durable before the blocks it names.
            # One fsync per commit interval, not per block.
            self._sync_active_pack()
            self._pack_db.commit()
            self._pack_db.execute("BEGIN")
            self._pack_puts_since_commit = 0

    def retrieve_block(self, h: str) -> bytes:
        """Return the encrypted blob for a given hash from its pack file."""
        row = self._pack_db.execute(
            "SELECT pack_id, offset, length FROM pack_index WHERE hash=?",
            (h,)).fetchone()
        if row is None:
            raise KeyError(h)
        pack_id, offset, length = row
        with open(self._pack_path(pack_id), 'rb') as f:
            f.seek(offset)
            # The record says itself which block it is, and that is read
            # instead of skipped. The index is a copy of what the packs
            # hold, and a copy can be wrong -- a pack rewritten under it,
            # a tail that never reached the disk, an index rebuilt from
            # somewhere else. Unchecked, this handed out whatever lay at
            # that offset, and the one who asked had no way of knowing.
            header = f.read(68)
            if len(header) < 68:
                msg = _("Pack {pack_id:06x} ends before the block the index points at: {hash}")
                msg = msg.format(pack_id=pack_id, hash=h)
                raise OTPmeException(msg)
            stored_hash = header[:64].decode('ascii', errors='replace')
            if stored_hash != h:
                msg = _("Wrong block at offset {offset} of pack {pack_id:06x}: {stored} instead of {wanted}")
                msg = msg.format(offset=offset, pack_id=pack_id,
                                stored=stored_hash, wanted=h)
                raise OTPmeException(msg)
            stored_length = struct.unpack('>I', header[64:68])[0]
            if stored_length != length:
                msg = _("Block {hash} is {stored} bytes in pack {pack_id:06x}, the index says {wanted}")
                msg = msg.format(hash=h, stored=stored_length,
                                pack_id=pack_id, wanted=length)
                raise OTPmeException(msg)
            blob = f.read(length)
            if len(blob) != length:
                msg = _("Short read of block {hash}: {got} of {want} bytes")
                msg = msg.format(hash=h, got=len(blob), want=length)
                raise OTPmeException(msg)
            return blob

    def retrieve_blocks(self, hashes) -> list:
        """ Several blocks in one go, for a restore (see
        _RestorePipeline): one request per block cost a file of 14 KB
        0.8 ms of waiting, half of a restore of /usr/share/locale.

        Returns (blob, None) or (None, error) per block, in the order of
        <hashes>: a block that is missing or damaged fails its file
        alone. Stops after RETRIEVE_BLOCKS_BYTES, with one block at
        least; the client asks again for the rest.
        """
        if len(hashes) > RETRIEVE_BLOCKS_MAX:
            msg = _("Too many blocks asked for: {count}, {max} at most")
            msg = msg.format(count=len(hashes), max=RETRIEVE_BLOCKS_MAX)
            raise OTPmeException(msg)
        result = []
        size = 0
        for h in hashes:
            if result and size >= RETRIEVE_BLOCKS_BYTES:
                break
            try:
                blob = self.retrieve_block(h)
            except Exception as e:
                result.append((None, str(e) or type(e).__name__))
                continue
            size += len(blob)
            result.append((blob, None))
        return result

    # -- path helpers --

    def _gen_hash_name(self, name: str, snap_name: str) -> str:
        short = hashlib.sha1(name.encode("utf-8")).hexdigest()[:16]
        tree_name = f"{short}-{snap_name}.longname"
        return tree_name

    def _tree_entry_path(self, rel_path: str, snap_name: str) -> str:
        """Return the full path for a non-directory entry in tree/."""
        self._safe_rel_path(rel_path)
        dirname = os.path.dirname(rel_path)
        basename = os.path.basename(rel_path)
        tree_name = f"{basename}-{snap_name}"
        if len(tree_name.encode("utf-8")) > 255:
            tree_name = self._gen_hash_name(basename, snap_name)
        if dirname:
            candidate = os.path.join(str(self.tree_dir), dirname, tree_name)
        else:
            candidate = os.path.join(str(self.tree_dir), tree_name)
        # Guarantee the composed path stays inside tree_dir even if a
        # legitimate rel_path lands in a directory whose symlink chain
        # would escape the repo.
        self._ensure_in_tree(candidate)
        return candidate

    def _safe_rel_path(self, rel_path: str) -> str:
        """Reject client-supplied rel_paths that would escape tree_dir.

        os.path.join() silently discards its left operand when the right
        operand is absolute, and it does not normalise ".." segments, so
        every write/chown/chmod site that trusted rel_path was a
        traversal primitive. Callers must run this before computing any
        filesystem path from rel_path.
        """
        if not isinstance(rel_path, str):
            raise OTPmeException(
                f"Invalid rel_path type: {type(rel_path).__name__}")
        if "\x00" in rel_path:
            raise OTPmeException("rel_path contains NUL byte")
        if os.path.isabs(rel_path):
            raise OTPmeException(
                f"Refusing absolute rel_path: {rel_path!r}")
        parts = rel_path.replace("\\", "/").split("/")
        if any(p == ".." for p in parts):
            raise OTPmeException(
                f"Refusing rel_path with '..' segment: {rel_path!r}")
        return rel_path

    def _ensure_in_tree(self, abs_path: str) -> str:
        """Reject paths that resolve outside self.tree_dir.

        Second line of defence for callers that compose an absolute path
        from rel_path plus a per-snapshot suffix/basename: even if
        rel_path passed _safe_rel_path, symlinks within the repo could
        still land the final path outside. Returns the canonical path.
        """
        tree_dir_real = os.path.realpath(str(self.tree_dir))
        resolved = os.path.realpath(abs_path)
        if os.path.commonpath([tree_dir_real, resolved]) != tree_dir_real:
            raise OTPmeException(
                f"Path escapes tree_dir: {abs_path!r}")
        return resolved

    @staticmethod
    def _write_gz(path: str, text: str) -> None:
        """Write text as gzip-compressed file."""
        with open(path, 'wb') as fh:
            fh.write(gzip.compress(text.encode('utf-8')))

    @staticmethod
    def _read_gz(path: str) -> str:
        """Read a gzip-compressed (or plain) text file."""
        with open(path, 'rb') as fh:
            raw = fh.read()
        if raw[:2] == b'\x1f\x8b':
            return gzip.decompress(raw).decode('utf-8')
        return raw.decode('utf-8')

    # -- snapshot management --

    @staticmethod
    def _safe_snap_name(snap_name: str) -> str:
        """Reject client-supplied snapshot names that would escape the
        snapshots dir.

        snap_name is used unmodified as a path component (snap_dir /
        snap_chunks_path / ...). pathlib's '/' operator
        discards its left operand on an absolute right operand and never
        normalises "..", so an unchecked snap_name is a traversal
        primitive -- and backup mode runs as root. Restrict it to a
        single, harmless path component (mirrors _safe_rel_path).
        """
        if not isinstance(snap_name, str):
            raise OTPmeException(
                f"Invalid snap_name type: {type(snap_name).__name__}")
        if not snap_name:
            raise OTPmeException("Empty snap_name")
        if "\x00" in snap_name:
            raise OTPmeException("snap_name contains NUL byte")
        if "/" in snap_name or "\\" in snap_name:
            raise OTPmeException(
                f"Refusing snap_name with path separator: {snap_name!r}")
        if snap_name in (".", ".."):
            raise OTPmeException(f"Refusing snap_name: {snap_name!r}")
        # The directories of the repository: a restore mount takes a path
        # starting with them for one of its own and refuses it from the
        # client, see OTPmeBackupP1._process().
        if snap_name in ("tree", "snapshots"):
            raise OTPmeException(f"Refusing snap_name: {snap_name!r}")
        return snap_name


    def snap_dir(self, name: str) -> Path:
        self._safe_snap_name(name)
        return self.snapshots_dir / name

    def _snap_index_db_path(self) -> str:
        """Return path for the shared snap-index SQLite database."""
        return str(self.root / "snap_index.db")

    def snap_chunks_path(self, name: str) -> Path:
        """Return path to the snapshot chunks file."""
        return self.snap_dir(name) / "chunks"

    def _open_snap_db(self, readonly: bool = False) -> sqlite3.Connection:
        """Open the shared snap-index SQLite database.

        A read-only connection must not touch the database file: setting the
        journal mode or creating the tables would fail on a repository we may
        only read (a restore mount serves the index with the privileges of the
        mount user). It is opened with mode=ro and query_only, so an attempt
        to write is an error here and not somewhere deep in a query.
        """
        if self._snap_db is not None:
            if not readonly and self._snap_db_readonly:
                msg = _("Snap-index is open read-only.")
                raise OTPmeException(msg)
            return self._snap_db
        db_path = self._snap_index_db_path()
        if readonly and not os.path.exists(db_path):
            return None
        if readonly:
            db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            db.execute("PRAGMA query_only=1")
        else:
            db = sqlite3.connect(db_path)
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
        db.execute("PRAGMA cache_size=-65536")  # 64 MiB cache
        self._snap_db_readonly = readonly
        if readonly:
            self._check_snap_schema(db, readonly=True)
        else:
            db.execute("""CREATE TABLE IF NOT EXISTS entries (
                entry_id INTEGER PRIMARY KEY,
                key TEXT NOT NULL,
                value BLOB NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS idx_entries_key ON entries(key)")
            db.execute("""CREATE TABLE IF NOT EXISTS snap_meta (
                snap_name TEXT PRIMARY KEY,
                snap_id INTEGER NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS name_map (
                hmac_hex TEXT PRIMARY KEY,
                enc_name BLOB NOT NULL)""")
            # Which entry belongs to which snapshot. Answering that for one
            # path has to be a single indexed query: we must not need the
            # whole membership of a snapshot in memory to serve one lookup.
            db.execute("""CREATE TABLE IF NOT EXISTS snap_entries (
                snap_id INTEGER NOT NULL,
                entry_id INTEGER NOT NULL,
                PRIMARY KEY (snap_id, entry_id)) WITHOUT ROWID""")
            self._drop_entry_index(db)
            self._check_snap_schema(db)

        self._snap_db = db
        return db

    @staticmethod
    def _drop_entry_index(db) -> None:
        """Drop the index of snap_entries by entry_id, if a repository has it.

        It answered "does any snapshot still reference this entry?", and
        nothing else needs it: every lookup goes by snapshot and entry, which
        is the primary key. But a snapshot holds a row for every file, and
        nearly every entry is in nearly every snapshot, so the rows of one
        snapshot are spread over the whole index. Deleting a snapshot wrote
        every page of it twice, once to the WAL and once back: 25 minutes
        for one snapshot of 14.5 million files on an SSD, more than an hour
        on the backup server, 10 GiB of WAL each time (measured 2026-11-20
        on a 33 GB index of 44 snapshots). Without it the same delete is
        31 seconds; _remove_snap_from_index() finds the orphans by the
        primary key.

        secure_delete is a compile time default on Debian: it would zero
        every page of the dropped index. They held snapshot and entry
        numbers, there is nothing to wipe. Without it the drop reads the
        index once and writes next to nothing: 300 seconds and 10 MiB of
        WAL instead of 21 minutes and 10 GiB, once per repository.
        """
        row = db.execute("SELECT 1 FROM sqlite_master WHERE type='index' "
                        "AND name='idx_snap_entries_entry'").fetchone()
        if row is None:
            return
        logger.info("Dropping index idx_snap_entries_entry of the snap-index ...")
        secure_delete = db.execute("PRAGMA secure_delete").fetchone()[0]
        db.execute("PRAGMA secure_delete=OFF")
        try:
            db.execute("DROP INDEX idx_snap_entries_entry")
            db.commit()
        finally:
            db.execute(f"PRAGMA secure_delete={int(secure_delete)}")

    def _check_snap_schema(self, db, readonly: bool = False) -> None:
        """Stamp the snap-index schema version, migrate or refuse another one.

        Schema 3 is migrated to 4, see _migrate_snap_schema_4(). An older
        one has to be created anew, and a newer one needs a newer OTPme. We
        say that instead of answering every lookup with "not found", which
        would look like an empty snapshot rather than a repository we
        cannot read. See _SNAP_SCHEMA_VERSION for what changed when.

        A read-only connection only checks: an empty repository it cannot
        stamp is nothing to complain about either, and one of schema 3 it
        cannot migrate.
        """
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version == _SNAP_SCHEMA_VERSION:
            return
        if version > _SNAP_SCHEMA_VERSION:
            # An older backupd than the one that wrote it would take the
            # entries for its own format and read them wrong.
            msg = _("Repository uses snap-index schema {version}, this OTPme knows schema {expected} only. Update OTPme.")
            msg = msg.format(version=version, expected=_SNAP_SCHEMA_VERSION)
            raise OTPmeException(msg)
        try:
            row = db.execute("SELECT entry_id FROM entries LIMIT 1").fetchone()
        except sqlite3.OperationalError:
            # No entries table yet -> nothing was ever written.
            return
        if row is None:
            if readonly:
                return
            db.execute(f"PRAGMA user_version = {_SNAP_SCHEMA_VERSION}")
            return
        if version == 3:
            if readonly:
                msg = _("Repository uses snap-index schema 3. It is migrated to schema {expected} the next time a backup opens it.")
                msg = msg.format(expected=_SNAP_SCHEMA_VERSION)
                raise OTPmeException(msg)
            self._migrate_snap_schema_4(db)
            return
        msg = _("Repository uses snap-index schema {version}, expected {expected}. It has to be created anew.")
        msg = msg.format(version=version, expected=_SNAP_SCHEMA_VERSION)
        raise OTPmeException(msg)

    def _migrate_snap_schema_4(self, db) -> None:
        """Rewrite the entries of a schema 3 snap-index in the format of 4.

        Only the values change: entry_id and key stay, and with them
        snap_entries, the key index and the chunk lists of the snapshots.

        In blocks of _SNAP_MIGRATION_BLOCK entries, each one transaction
        that stores the entry_id it got to in the table snap_migration.
        In one transaction the WAL grew to the size of the entries table
        (6 GB for 16 million entries); after each block it is truncated.
        Interrupted, the next open goes on from the stored entry_id: the
        entries up to it have the new format, those after it the old. The
        user_version is set by the last block, so nothing reads the index
        before all of it is rewritten.

        The transactions are IMMEDIATE and read where to go on inside: a
        second process opening the repository at the same time waits and
        goes on with the next block, or finds the work done.
        """
        if db.in_transaction:
            db.commit()
        max_id = db.execute("SELECT MAX(entry_id) FROM entries").fetchone()[0] or 0
        # MAX() and not count(): that one reads the whole key index.
        logger.info("Migrating snap-index to schema %d: %s (entry IDs up to %d)",
                    _SNAP_SCHEMA_VERSION, self._snap_index_db_path(), max_id)
        start = time.time()
        while True:
            db.execute("BEGIN IMMEDIATE")
            try:
                version = db.execute("PRAGMA user_version").fetchone()[0]
                if version >= _SNAP_SCHEMA_VERSION:
                    # Done by another process.
                    db.rollback()
                    return
                last_id, finished = self._migrate_snap_block(db)
                db.commit()
            except BaseException:
                db.rollback()
                raise
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            if finished:
                logger.info("Migrated snap-index to schema %d in %.0f s: %s",
                            _SNAP_SCHEMA_VERSION, time.time() - start,
                            self._snap_index_db_path())
                return
            logger.info("Migrating snap-index to schema %d: entry %d of %d",
                        _SNAP_SCHEMA_VERSION, last_id, max_id)

    @staticmethod
    def _migrate_snap_block(db) -> tuple:
        """Rewrite the next block of the migration to schema 4, in the
        transaction of the caller. Returns the last entry_id it got to and
        whether that was the last block; the last one sets user_version."""
        db.execute("""CREATE TABLE IF NOT EXISTS snap_migration (
            last_entry_id INTEGER NOT NULL)""")
        row = db.execute("SELECT last_entry_id FROM snap_migration").fetchone()
        last_id = row[0] if row else 0
        done = 0
        # Read in parts, each one read to the end before it is written: a
        # block can be large, and a SELECT must not run over rows the same
        # connection changes.
        while done < _SNAP_MIGRATION_BLOCK:
            part = min(10000, _SNAP_MIGRATION_BLOCK - done)
            rows = db.execute("SELECT entry_id, value FROM entries "
                            "WHERE entry_id > ? ORDER BY entry_id LIMIT ?",
                            (last_id, part)).fetchall()
            if not rows:
                break
            db.executemany("UPDATE entries SET value=? WHERE entry_id=?",
                        [(_entry_v3_to_v4(val), entry_id)
                        for entry_id, val in rows])
            last_id = rows[-1][0]
            done += len(rows)
            if len(rows) < part:
                break
        finished = done < _SNAP_MIGRATION_BLOCK
        if finished:
            db.execute("DROP TABLE snap_migration")
            db.execute(f"PRAGMA user_version = {_SNAP_SCHEMA_VERSION}")
        else:
            db.execute("DELETE FROM snap_migration")
            db.execute("INSERT INTO snap_migration (last_entry_id) VALUES (?)",
                        (last_id,))
        return last_id, finished

    def _get_snap_id(self, snap_name: str) -> int:
        """Get numeric snap_id for a snapshot name. Creates one if missing."""
        if snap_name in self._snap_id_cache:
            return self._snap_id_cache[snap_name]
        db = self._snap_db
        row = db.execute("SELECT snap_id FROM snap_meta WHERE snap_name=?",
                         (snap_name,)).fetchone()
        if row is not None:
            self._snap_id_cache[snap_name] = row[0]
            return row[0]
        # Assign new ID
        row = db.execute("SELECT MAX(snap_id) FROM snap_meta").fetchone()
        new_id = (row[0] or 0) + 1
        db.execute("INSERT INTO snap_meta (snap_name, snap_id) VALUES (?, ?)",
                   (snap_name, new_id))
        self._snap_id_cache[snap_name] = new_id
        return new_id

    def _resolve_snap_id(self, snap_name: str) -> int:
        """Get snap_id (no creation). Returns 0 if not found."""
        if snap_name in self._snap_id_cache:
            return self._snap_id_cache[snap_name]
        db = self._snap_db
        if db is None:
            db = self._connect_snap_db_ro()
            if db is None:
                return 0
            try:
                row = db.execute("SELECT snap_id FROM snap_meta WHERE snap_name=?",
                                 (snap_name,)).fetchone()
                if row is None:
                    return 0
                self._snap_id_cache[snap_name] = row[0]
                return row[0]
            finally:
                db.close()
        row = db.execute("SELECT snap_id FROM snap_meta WHERE snap_name=?",
                         (snap_name,)).fetchone()
        if row is None:
            return 0
        self._snap_id_cache[snap_name] = row[0]
        return row[0]

    def _open_snap_session(self, snap_name: str) -> None:
        """Open a shared snap-index SQLite session for snap_name."""
        if self._active_snap_id is not None:
            return
        self._open_snap_db()
        self._snap_db.execute("BEGIN")
        self._active_snap_id = self._get_snap_id(snap_name)
        self._active_snap_name = snap_name
        self._snap_puts_since_commit = 0
        # Open streaming gzip writer for chunks file
        chunks_path = self.snap_chunks_path(snap_name)
        self._chunks_gz = gzip.open(str(chunks_path), 'wt')

    def _close_snap_session(self) -> None:
        """Commit and close the active snap-index SQLite session."""
        if self._chunks_gz is not None:
            self._chunks_gz.close()
            self._chunks_gz = None
        self._active_snap_name = None
        if self._snap_db is not None:
            self._snap_db.commit()
            self._snap_db.close()
            self._snap_db = None
            self._snap_db_readonly = False
        self._active_snap_id = None
        self._snap_id_cache = {}

    def _snap_periodic_commit(self) -> None:
        """Periodic commit of snap writes."""
        self._snap_puts_since_commit += 1
        if self._snap_puts_since_commit >= self._commit_interval:
            self._snap_db.commit()
            self._snap_db.execute("BEGIN")
            self._snap_puts_since_commit = 0

    def _snap_index_put(self, snap_name: str, rel_path: str, entry_data: bytes) -> None:
        """Write a binary entry to the snap-index SQLite.

        Always inserts a new entry row and links it to the snapshot.
        Orphaned old entries (same key, no snap reference) are cleaned
        up during snapshot deletion.
        """
        snap_id = self._active_snap_id
        if snap_id is None:
            snap_id = self._resolve_snap_id(snap_name)
            if snap_id == 0:
                raise RuntimeError(f"No snap_id for {snap_name}")
        self._snap_periodic_commit()
        cur = self._snap_db.execute(
            "INSERT INTO entries (key, value) VALUES (?, ?)",
            (rel_path, entry_data))
        entry_id = cur.lastrowid
        self._snap_db.execute(
            "INSERT OR IGNORE INTO snap_entries (snap_id, entry_id) VALUES (?, ?)",
            (snap_id, entry_id))
        # Stream the chunk IDs to the chunks file
        if self._chunks_gz is not None:
            for h in _entry_chunk_hashes(entry_data):
                self._chunks_gz.write(h + '\n')

    def _snap_index_link(self, snap_name: str, rel_path: str,
                         from_snap: str = None) -> None:
        """Link an unchanged entry to a new snapshot.

        Finds the entry_id for the given key in from_snap (or the latest
        entry_id if from_snap is not given) and links it to the new snapshot.
        """
        snap_id = self._active_snap_id
        if snap_id is None:
            snap_id = self._resolve_snap_id(snap_name)
            if snap_id == 0:
                raise RuntimeError(f"No snap_id for {snap_name}")
        self._snap_periodic_commit()
        # Find entry_id: prefer the one from from_snap, fall back to latest
        entry_id = None
        if from_snap is not None:
            from_snap_id = self._resolve_snap_id(from_snap)
            if from_snap_id != 0:
                row = self._snap_db.execute(
                    "SELECT e.entry_id FROM entries e "
                    "JOIN snap_entries se ON se.entry_id = e.entry_id "
                    "WHERE e.key = ? AND se.snap_id = ? "
                    "ORDER BY e.entry_id DESC LIMIT 1",
                    (rel_path, from_snap_id)).fetchone()
                if row is not None:
                    entry_id = row[0]
        if entry_id is None:
            row = self._snap_db.execute(
                "SELECT entry_id FROM entries WHERE key=? ORDER BY entry_id DESC LIMIT 1",
                (rel_path,)).fetchone()
            if row is None:
                return
            entry_id = row[0]
        self._snap_db.execute(
            "INSERT OR IGNORE INTO snap_entries (snap_id, entry_id) VALUES (?, ?)",
            (snap_id, entry_id))
        # Stream the chunk IDs to the chunks file
        if self._chunks_gz is not None:
            val = self._snap_db.execute(
                "SELECT value FROM entries WHERE entry_id=?",
                (entry_id,)).fetchone()[0]
            for h in _entry_chunk_hashes(val):
                self._chunks_gz.write(h + '\n')

    # All entries of one snapshot, ordered by path. Ordering by entry_id
    # within a path lets the reader keep the last row of each path group,
    # which is the same "latest wins" rule _snap_index_get() applies.
    _SNAP_ITER_SQL = ("SELECT e.key, e.value FROM snap_entries se "
                    "JOIN entries e ON e.entry_id = se.entry_id "
                    "WHERE se.snap_id = ? "
                    "ORDER BY e.key, e.entry_id")
    # INDEXED BY, and it has to stay there.
    #
    # Without it SQLite drives this from snap_entries: it walks every
    # entry of the snapshot, looks each one up in entries by rowid,
    # applies the path filter afterwards and sorts what is left. On a
    # repository of 15 million entries that is 53 seconds to answer a
    # listing of 34 of them (measured 2026-10-06 on a 20 GB index);
    # with the index on the key it is 7 milliseconds.
    #
    # The planner has no statistics to know better -- ANALYZE has never
    # run on these databases -- and it picks the same plan for a plain
    # range without the OR, so this is not about the shape of the
    # condition. Naming the index says what the schema already says
    # about snap_entries: the path is what this query is looking for,
    # the snapshot is only the question whether the entry belongs to it.
    _SNAP_ITER_FILTER_SQL = ("SELECT e.key, e.value FROM entries e "
                    "INDEXED BY idx_entries_key "
                    "JOIN snap_entries se ON se.entry_id = e.entry_id "
                    "AND se.snap_id = ? "
                    "WHERE (e.key = ? OR (e.key > ? AND e.key < ?)) "
                    "ORDER BY e.key, e.entry_id")
    # The first path of the snapshot from a point on, for _iter_children().
    _SNAP_NEXT_KEY_SQL = ("SELECT e.key FROM entries e "
                    "INDEXED BY idx_entries_key "
                    "JOIN snap_entries se ON se.entry_id = e.entry_id "
                    "AND se.snap_id = ? "
                    "WHERE e.key >= ? AND e.key < ? "
                    "ORDER BY e.key LIMIT 1")
    _SNAP_KEY_SQL = ("SELECT e.key, e.value FROM entries e "
                    "INDEXED BY idx_entries_key "
                    "JOIN snap_entries se ON se.entry_id = e.entry_id "
                    "AND se.snap_id = ? "
                    "WHERE e.key = ? "
                    "ORDER BY e.entry_id")

    @staticmethod
    def _iter_latest_per_key(rows):
        """Yield (key, value) keeping the last row of each key group."""
        last_key = None
        last_val = None
        for key, val in rows:
            if last_key is not None and key != last_key:
                yield last_key, last_val
            last_key = key
            last_val = val
        if last_key is not None:
            yield last_key, last_val

    def _iter_children(self, db, snap_id: int, filter_path: Optional[str]):
        """Yield (key, value) of a directory and of its children, not deeper.

        What ls shows without --recursive. It used to read the whole
        subtree and leave out on the client what was deeper: 19 minutes
        to list a directory of 210 mailboxes. This way the same listing
        is 0.3 seconds on a copy of that index (measured 2026-11-21).

        Everything below a child sorts between child + "/" and child +
        "0", the character after "/". So the next child is found with one
        indexed query, and its subtree is skipped with the next one. A
        sibling like child + "-old" sorts before child + "/" and is found
        on the way. A child without a row of its own is left out, like
        the client did.
        """
        if filter_path is None:
            prefix = ""
            end = "\U0010ffff"
        else:
            rows = db.execute(self._SNAP_KEY_SQL, (snap_id, filter_path))
            yield from self._iter_latest_per_key(rows)
            prefix = filter_path + "/"
            end = filter_path + "0"
        start = prefix
        while True:
            row = db.execute(self._SNAP_NEXT_KEY_SQL,
                            (snap_id, start, end)).fetchone()
            if row is None:
                return
            key = row[0]
            child = prefix + key[len(prefix):].split("/", 1)[0]
            if key == child:
                rows = db.execute(self._SNAP_KEY_SQL, (snap_id, child))
                yield from self._iter_latest_per_key(rows)
                start = child + "\x00"
            else:
                start = child + "0"

    def _iter_snap_index(self, snap_name: str):
        """Yield (rel_path, entry_data_bytes) tuples for a snapshot from SQLite."""
        snap_id = self._resolve_snap_id(snap_name)
        if snap_id == 0:
            return
        # Use the connection we already have: after a privilege drop we could
        # not open the repository a second time.
        db = self._snap_db
        own_db = False
        if db is None:
            db = self._connect_snap_db_ro()
            if db is None:
                return
            own_db = True
        try:
            rows = db.execute(self._SNAP_ITER_SQL, (snap_id,))
            yield from self._iter_latest_per_key(rows)
        finally:
            if own_db:
                db.close()


    def read_chunks_file(self, snap_name: str) -> set:
        """Read the chunks file and return a set of chunk IDs."""
        return set(self.iter_chunks_file(snap_name))

    def iter_chunks_file(self, snap_name: str):
        """Yield the chunk IDs from the chunks file one at a time (streaming)."""
        chunks_path = self.snap_chunks_path(snap_name)
        if not chunks_path.exists():
            return
        try:
            with gzip.open(str(chunks_path), 'rt') as f:
                for line in f:
                    line = line.strip()
                    if line:
                        yield line
        except EOFError:
            pass

    def _iter_live_chunks(self, snap_name: str):
        """Yield the chunk IDs of a snapshot the GC has to keep.

        iter_chunks_file() is fine for a snapshot that is deleted: what
        it misses stays in the repository. For one that is kept, what it
        misses is deleted -- a chunks file that is gone or cut off made
        the GC remove blocks of a snapshot that is still there.

        So a chunks file that is gone or cannot be read to its end is
        replaced by the snap-index, the source it is written from. That
        is slow (minutes instead of seconds for a large snapshot, measured
        2026-12-11), but only in this case. What was read of the file
        before it broke is yielded too: a chunk ID more is a block kept.

        A complete snapshot the snap-index does not know either stops
        the GC, before it deleted anything. An incomplete one (a backup
        that broke off) does not: it would stop every GC for good.
        """
        chunks_path = self.snap_chunks_path(snap_name)
        if chunks_path.exists():
            try:
                with gzip.open(str(chunks_path), 'rt') as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            yield line
                return
            except (EOFError, OSError, zlib.error) as e:
                logger.warning("Chunks file of snapshot '%s' is damaged, "
                            "reading its chunks from the snap-index: %s",
                            snap_name, e)
        else:
            logger.warning("Chunks file of snapshot '%s' is missing, "
                        "reading its chunks from the snap-index.",
                        snap_name)
        found = yield from self._iter_index_chunks(snap_name)
        if found:
            return
        if not self.is_complete(snap_name):
            logger.warning("Incomplete snapshot '%s' has no chunks, "
                        "its blocks are not kept.", snap_name)
            return
        msg = _("Cannot get the chunks of snapshot '{snap_name}': its chunks file is missing or damaged and the snap-index does not know it. Nothing was deleted.")
        msg = msg.format(snap_name=snap_name)
        raise OTPmeException(msg)

    def _iter_index_chunks(self, snap_name: str):
        """Yield the chunk IDs of all entries of a snapshot from the
        snap-index. All of them, not only the latest per path: more is
        safe here. Returns False if the snap-index does not know the
        snapshot or cannot be opened."""
        snap_id = self._resolve_snap_id(snap_name)
        if snap_id == 0:
            return False
        db = self._snap_db
        own_db = False
        if db is None:
            db = self._connect_snap_db_ro()
            if db is None:
                return False
            own_db = True
        try:
            rows = db.execute("SELECT e.value FROM snap_entries se "
                            "JOIN entries e ON e.entry_id = se.entry_id "
                            "WHERE se.snap_id = ?", (snap_id,))
            for (value,) in rows:
                yield from _entry_chunk_hashes(value)
        finally:
            if own_db:
                db.close()
        return True

    @staticmethod
    def _build_index_entry(meta: dict) -> bytes:
        """Build a binary snap-index value from a meta dict.

        Format: 43-byte header + 4-byte extra_len + extra + 4-byte acl_len +
        acl + 4-byte default_acl_len + default_acl + 4-byte xattrs_len +
        xattrs. The extra of a file is a 4-byte count, a 1-byte hash length
        and the chunk IDs. 4 bytes for each, see schema 4 at
        _SNAP_SCHEMA_VERSION.
        Header: type_id(B) mode(H) uid(I) gid(I) size(Q) ctime(d) mtime(d) atime(d)
        """
        entry_type = meta["type"]
        type_id = _SNAP_TYPE_IDS[entry_type]
        size = meta.get("size", 0) if entry_type == "file" else 0
        header = _SNAP_HEADER.pack(
            type_id,
            meta['mode'],
            meta['uid'],
            meta['gid'],
            size,
            float(meta.get('ctime', 0)),
            float(meta.get('mtime', 0)),
            float(meta.get('atime', 0)),
        )
        # Type-specific extra data
        if entry_type == 'symlink':
            extra = meta.get('symlink_target', '').encode('utf-8')
        elif entry_type == 'hardlink':
            extra = meta.get('link_target', '').encode('utf-8')
        elif entry_type in ('blockdev', 'chardev'):
            extra = struct.pack('>II', meta.get('devmajor', 0), meta.get('devminor', 0))
        elif entry_type == 'file':
            chunk_hashes = meta.get('chunk_hashes', [])
            if chunk_hashes:
                raw_hashes = b''.join(bytes.fromhex(h) for h in chunk_hashes)
                hash_len = len(raw_hashes) // len(chunk_hashes)
                extra = struct.pack('>IB', len(chunk_hashes), hash_len) + raw_hashes
            else:
                extra = struct.pack('>IB', 0, 0)
        else:
            extra = b''
        # ACL
        acl = (meta.get('acl', '') or '').encode('utf-8')
        default_acl = (meta.get('default_acl', '') or '').encode('utf-8')
        xattrs = _pack_xattrs(meta.get('xattrs'))
        return (header
                + struct.pack('>I', len(extra)) + extra
                + struct.pack('>I', len(acl)) + acl
                + struct.pack('>I', len(default_acl)) + default_acl
                + struct.pack('>I', len(xattrs)) + xattrs)

    @staticmethod
    def _parse_index_entry(val: bytes) -> Optional[dict]:
        """Parse a binary snap-index value into a dict.

        Returns dict with type, mode, uid, gid, size, ctime, mtime, atime,
        and optionally symlink_target, link_target, devmajor, devminor,
        chunk_hashes, acl, default_acl, xattrs.
        Returns None if data is too short.
        """
        if len(val) < _SNAP_HEADER_SIZE + 4:
            return None
        type_id, mode, uid, gid, size, ctime, mtime, atime = _SNAP_HEADER.unpack_from(val)
        entry_type = _SNAP_ID_TYPES.get(type_id)
        if entry_type is None:
            return None
        entry = {
            'type': entry_type,
            'mode': mode,
            'uid': uid,
            'gid': gid,
            'size': size,
            'ctime': ctime,
            'mtime': mtime,
            'atime': atime,
        }
        off = _SNAP_HEADER_SIZE
        extra_len = struct.unpack_from('>I', val, off)[0]
        off += 4
        extra_data = val[off:off + extra_len]
        off += extra_len

        if entry_type == 'symlink':
            entry['symlink_target'] = extra_data.decode('utf-8')
        elif entry_type == 'hardlink':
            entry['link_target'] = extra_data.decode('utf-8')
        elif entry_type in ('blockdev', 'chardev') and len(extra_data) >= 8:
            entry['devmajor'], entry['devminor'] = struct.unpack('>II', extra_data)
        elif entry_type == 'file' and len(extra_data) >= 5:
            num_hashes, hash_len = struct.unpack_from('>IB', extra_data)
            if num_hashes > 0 and hash_len > 0:
                raw = extra_data[5:]
                entry['chunk_hashes'] = [
                    raw[i:i + hash_len].hex()
                    for i in range(0, num_hashes * hash_len, hash_len)
                ]

        # ACL
        if off + 4 <= len(val):
            acl_len = struct.unpack_from('>I', val, off)[0]
            off += 4
            if acl_len > 0 and off + acl_len <= len(val):
                entry['acl'] = val[off:off + acl_len].decode('utf-8')
            off += acl_len
        # Default ACL (directories only).
        if off + 4 <= len(val):
            default_acl_len = struct.unpack_from('>I', val, off)[0]
            off += 4
            if default_acl_len > 0 and off + default_acl_len <= len(val):
                entry['default_acl'] = val[off:off + default_acl_len].decode('utf-8')
            off += default_acl_len
        # Extended attributes. Only a pack mode backup collects them, so in
        # tree mode the field is there but empty.
        if off + 4 <= len(val):
            xattrs_len = struct.unpack_from('>I', val, off)[0]
            off += 4
            if xattrs_len > 0 and off + xattrs_len <= len(val):
                entry['xattrs'] = _unpack_xattrs(val[off:off + xattrs_len])
        return entry

    def get_snap_index_info(self, snap_name: str = None) -> dict:
        """Return size and fingerprint of the shared snap-index SQLite DB.

        Returns dict with 'size' (file size) and 'fingerprint' (string
        that changes whenever the DB content changes).
        Performs a WAL checkpoint first so the .db file contains all data.
        """
        db_path = self._snap_index_db_path()
        if not os.path.exists(db_path):
            return {'size': 0, 'fingerprint': ''}
        db = sqlite3.connect(db_path)
        try:
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            row = db.execute("SELECT COUNT(*) FROM entries").fetchone()
            entries = row[0] if row else 0
        finally:
            db.close()
        size = os.path.getsize(db_path)
        mtime = os.path.getmtime(db_path)
        fp = f"{entries}:{size}:{mtime}"
        return {'size': size, 'fingerprint': fp}

    def get_snap_index_size(self, snap_name: str) -> int:
        """Return the file size of the shared snap-index SQLite DB in bytes."""
        return self.get_snap_index_info(snap_name)['size']

    def get_snap_index_chunk(self, snap_name: str, offset: int, chunk_size: int) -> bytes:
        """Read a zlib-compressed chunk from the snap-index SQLite DB file."""
        db_path = self._snap_index_db_path()
        with open(db_path, 'rb') as f:
            f.seek(offset)
            raw = f.read(chunk_size)
        return zlib.compress(raw, 1)

    def open_ctime_cursor(self, snap_name: str) -> None:
        """ Start handing out the ctimes of a snapshot, see next_ctimes().

        On a connection of its own, read-only: a backup asks before it
        creates its snapshot, and the snap-index of this session must not
        be opened read-only for that (_open_snap_db()).
        """
        self.close_ctime_cursor()
        snap_id = self._resolve_snap_id(snap_name)
        if snap_id == 0:
            raise FileNotFoundError(f"Snapshot not found: {snap_name}")
        db = self._connect_snap_db_ro()
        if db is None:
            raise FileNotFoundError(f"Snapshot not found: {snap_name}")
        try:
            cursor = db.execute(self._SNAP_CTIMES_SQL, (snap_id,))
        except Exception:
            db.close()
            raise
        self._ctime_db = db
        self._ctime_rows = cursor

    def next_ctimes(self, count: int = 50000) -> bytes:
        """ The next <count> paths of the snapshot of open_ctime_cursor()
        as _CTIME_RECORDs. Empty when there are no more.

        A backup to a remote server needs no more of the snapshot before:
        a file with the ctime it had there is linked, not read. It used
        to download the whole snap-index for that, every snapshot of the
        repository: 4.7 GB for 500,000 paths, where this is 12 MB.

        A path that is in the snapshot twice comes twice, the newer entry
        last (_SNAP_CTIMES_SQL). The client keeps the last one, which is
        the one _SNAP_GET_SQL finds.
        """
        rows = getattr(self, '_ctime_rows', None)
        if rows is None:
            return b""
        pack = _CTIME_RECORD.pack
        out = []
        for key, ctime_bytes in rows.fetchmany(count):
            if ctime_bytes is not None and len(ctime_bytes) == 8:
                ctime = struct.unpack('>d', ctime_bytes)[0]
            else:
                # No ctime any file has: the backup reads it again, as
                # it did when it found no ctime in the entry. Not left
                # out, an older entry of the path would count then.
                ctime = _NO_CTIME
            out.append(pack(_path_digest(key), ctime))
        if not out:
            self.close_ctime_cursor()
        return b"".join(out)

    def close_ctime_cursor(self) -> None:
        db = getattr(self, '_ctime_db', None)
        self._ctime_db = None
        self._ctime_rows = None
        if db is not None:
            db.close()

    def create_snapshot(self, name: str) -> None:
        """Create the snapshot directory and open its index session.

        A snapshot is written once. Handing out a name that is already
        there would open it for writing again -- a finished one included,
        whose entries somebody is relying on -- so a name is taken or it
        is free, and one that broke off half way is taken as well. A
        backup that has to be repeated takes a new name.
        """
        if self.snap_dir(name).exists():
            msg = f"Snapshot exists: {name}"
            raise OTPmeException(msg)
        self.snapshot = name
        self.file_count = 0
        self.inode_count = 0
        self.ref_count = 0
        self.start_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.snap_dir(name).mkdir(parents=True, exist_ok=True)
        os.chmod(self.snap_dir(name), SNAPSHOT_DIR_MODE)
        # Open snap-index session for this snapshot
        self._open_snap_session(name)

    def check_writable(self, name: str) -> None:
        """Make sure we may write to the given snapshot.

        Ours is the one create_snapshot() opened and finalize_snapshot()
        has not closed yet. Any other name is either a snapshot that is
        finished -- whose entries somebody is relying on -- or one that
        belongs to whoever is filling it.
        """
        if name == self.snapshot:
            return
        if self.snapshot is None:
            msg = f"No snapshot to write to: {name}"
        else:
            msg = f"Not our snapshot: {name} (we hold {self.snapshot})"
        raise OTPmeException(msg)

    def set_running(self, name: str) -> None:
        """Write a pidfile to mark the snapshot as currently running."""
        self.check_writable(name)
        pidfile = self.snap_dir(name) / "running"
        pidfile.write_text(str(os.getpid()))

    def clear_running(self, name: str) -> None:
        """Remove the running pidfile."""
        pidfile = self.snap_dir(name) / "running"
        if pidfile.exists():
            pidfile.unlink()

    def is_running(self, name: str) -> bool:
        """Check if a snapshot backup is currently running via pidfile.

        Returns True if the pidfile exists and the PID is alive.
        Removes stale pidfiles automatically.
        """
        pidfile = self.snap_dir(name) / "running"
        if not pidfile.exists():
            return False
        try:
            pid = int(pidfile.read_text().strip())
        except (ValueError, OSError):
            return True
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            # Process gone — stale pidfile
            logger.warning("Removing stale pidfile: %s", pidfile)
            try:
                pidfile.unlink()
            except OSError:
                pass
            return False
        except PermissionError:
            # Process exists but we can't signal it
            return True

    def finalize_snapshot(self, name: str,
                          total_bytes: int = 0,
                          stored_bytes: int = 0,
                          not_backed_up: int = 0) -> None:
        """Mark a snapshot as complete and write stats from internal counters.

        not_backed_up is the number of entries of the source that could
        not be read: the snapshot has all the rest, "otpme-backup list"
        shows the number next to its status.
        """
        self.check_writable(name)
        # From here on it is finished, so we hold nothing we may write
        # to any more. Done before the work below: whether marking it
        # complete succeeds or not, it is not ours to write to.
        self.snapshot = None
        self._close_snap_session()
        # The blocks before the index that names them, and both before
        # the snapshot is called complete. A failed sync raises here:
        # the snapshot stays incomplete.
        self._seal_active_pack()
        if self._pack_db is not None:
            self._pack_db.commit()
        self.clear_running(name)
        marker = self.snap_dir(name) / "complete"
        end_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_time = getattr(self, 'start_time', end_time)
        stats = {
            "files": self.file_count,
            "inodes": self.inode_count,
            "start_time": start_time,
            "end_time": end_time,
            "total_bytes": total_bytes,
            "stored_bytes": stored_bytes,
            "not_backed_up": not_backed_up,
        }
        lines = [f"{k}={v}" for k, v in stats.items()]
        marker.write_text("\n".join(lines) + "\n")
        os.chmod(marker, COMPLETE_MARKER_MODE)

    def read_complete_stats(self, name: str) -> dict:
        """Read stats from the complete marker file.

        Returns dict with keys like files, inodes, refs, or empty dict.
        """
        marker = self.snap_dir(name) / "complete"
        if not marker.exists():
            return {}
        content = marker.read_text().strip()
        if not content:
            return {}
        result = {}
        for line in content.split("\n"):
            if "=" in line:
                k, v = line.split("=", 1)
                try:
                    result[k] = int(v)
                except ValueError:
                    result[k] = v
        return result

    def is_complete(self, name: str) -> bool:
        """Check if a snapshot was completed successfully."""
        return (self.snap_dir(name) / "complete").exists()

    def write_entry(self, snap_name: str, rel_path: str, meta: dict) -> None:
        """Create a single entry in the snapshot.

        For directories: creates the dir in tree/ (shared by all snapshots).
        For all other types: creates a file in tree/<dir>/<name>-<snap>.

        Content format of that file:
            Line 1: relative path
            Line 2+: type-specific data

        Only creates the filesystem object — does NOT apply metadata.
        Call set_entry_metadata() after write_entry().  For directories,
        defer the call until all files are written (deepest-first) so
        that tree/ directory mtimes are not clobbered.
        """
        self.check_writable(snap_name)
        self._safe_rel_path(rel_path)
        entry_type = meta["type"]

        if self.mode != "pack":
            if entry_type == "dir":
                # A directory in tree/ is shared by all snapshots, so it can
                # not carry the metadata of this one. That lives in the index.
                tree_dir_path = os.path.join(str(self.tree_dir), rel_path) if rel_path != "." else str(self.tree_dir)
                self._ensure_in_tree(tree_dir_path)
                os.makedirs(tree_dir_path, exist_ok=True)
                self.inode_count += 1

            elif entry_type == "symlink":
                tree_path = self._tree_entry_path(rel_path, snap_name)
                self._ensure_in_tree(tree_path)
                os.makedirs(os.path.dirname(tree_path), exist_ok=True)
                self._write_gz(tree_path, f"{rel_path}\nSYMLINK\n{meta['symlink_target']}\n")
                self.file_count += 1
                self.inode_count += 1

            elif entry_type == "hardlink":
                tree_path = self._tree_entry_path(rel_path, snap_name)
                self._ensure_in_tree(tree_path)
                os.makedirs(os.path.dirname(tree_path), exist_ok=True)
                self._write_gz(tree_path, f"{rel_path}\nHARDLINK\n{meta['link_target']}\n")
                self.file_count += 1
                self.inode_count += 1

            elif entry_type in ("blockdev", "chardev"):
                tree_path = self._tree_entry_path(rel_path, snap_name)
                self._ensure_in_tree(tree_path)
                os.makedirs(os.path.dirname(tree_path), exist_ok=True)
                self._write_gz(tree_path, f"{rel_path}\n{entry_type.upper()}\n{meta['devmajor']} {meta['devminor']}\n")
                self.file_count += 1
                self.inode_count += 1

            elif entry_type in ("fifo", "socket"):
                tree_path = self._tree_entry_path(rel_path, snap_name)
                self._ensure_in_tree(tree_path)
                os.makedirs(os.path.dirname(tree_path), exist_ok=True)
                self._write_gz(tree_path, f"{rel_path}\n{entry_type.upper()}\n")
                self.file_count += 1
                self.inode_count += 1

            elif entry_type == "file":
                tree_path = self._tree_entry_path(rel_path, snap_name)
                self._ensure_in_tree(tree_path)
                os.makedirs(os.path.dirname(tree_path), exist_ok=True)
                content = f"{rel_path}\n{meta['size']} {meta['mtime']!r}\n"
                chunk_hashes = meta.get("chunk_hashes", [])
                content += "\n".join(chunk_hashes)
                if chunk_hashes:
                    content += "\n"
                self._write_gz(tree_path, content)
                self.file_count += 1
                self.inode_count += 1
        else:
            # Pack mode: only count files, no filesystem writes (no inodes)
            if entry_type != "dir":
                self.file_count += 1

        # Append to snap-index
        idx_meta = dict(meta)
        idx_meta["rel_path"] = rel_path
        self._snap_index_put(snap_name, rel_path,
                             self._build_index_entry(idx_meta))

    def set_entry_metadata(self, snap_name: str, rel_path: str, meta: dict) -> list:
        """Apply ownership, permissions, ACLs, and timestamps to an entry.
        Returns what could not be set, as text: empty if all of it was.

        For directories: applies to the tree/ dir, which is shared by all
        snapshots and therefore ends up with the metadata of the last backup.
        That is on purpose: it is what keeps the kernel from letting a user
        into an older snapshot of a directory he lost his permissions on. The
        metadata of *this* snapshot is in the index, see get_entry_full().
        For non-dirs: applies directly to the tree/ file, which is per
        snapshot.

        meta dict keys used here:
            type:           "dir" or one of the non-directory types
            mode:           int (file mode bits)
            uid, gid:       int
            atime, mtime:   float
            acl:            str or None

        The default ACL and the extended attributes are not applied: they
        live in the index, see write_entry() and _build_index_entry().
        """
        self.check_writable(snap_name)
        if self.mode == "pack":
            return []
        self._safe_rel_path(rel_path)
        if meta.get("type") == "dir":
            tree_dir_path = os.path.join(str(self.tree_dir), rel_path) if rel_path != "." else str(self.tree_dir)
            self._ensure_in_tree(tree_dir_path)
            targets = [tree_dir_path]
        else:
            tree_path = self._tree_entry_path(rel_path, snap_name)
            self._ensure_in_tree(tree_path)
            targets = [tree_path]

        # Never honour setuid/setgid/sticky bits from the client — backupd
        # runs as root, and letting the client set S_ISUID on a restored
        # file would give an unprivileged mounter an arbitrary root-owned
        # setuid binary. Strip 07000 unconditionally.
        safe_mode = stat.S_IMODE(meta["mode"]) & 0o0777

        # In tree mode owner, mode and ACL of the snapshot are those of
        # the tree/ entry: what cannot be set here is not in the backup.
        # All of it is tried, and what failed is returned; the client
        # counts the entry as not backed up. Not raised: a remote client
        # gets an exception only as an error text, and could not tell it
        # from one that has to end the backup.
        problems = []
        for target in targets:
            try:
                os.chown(target, meta["uid"], meta["gid"])
            except OSError as exc:
                problems.append(f"owner: {exc.strerror}")

            # Start from a clean slate. An entry in tree/ can already carry an
            # ACL: a directory is shared by all snapshots and keeps whatever
            # the last backup put on it, and anything we create inherits an
            # ACL from a default ACL further up in the repository. Setting an
            # ACL replaces the old one, but not setting any would leave it --
            # and chmod only recalculates the mask, so a leftover named entry
            # becomes effective again as soon as the mode carries group
            # permissions.
            try:
                _remove_acl(target)
                if meta.get("type") == "dir":
                    # The default ACL of this snapshot lives in the index. On the
                    # directory it would only make everything we create below it
                    # inherit an ACL, so we clear it and never set one.
                    _remove_acl(target, default=True)
            except OSError as exc:
                problems.append(f"old ACL kept: {exc.strerror}")

            try:
                os.chmod(target, safe_mode)
            except OSError as exc:
                problems.append(f"mode: {exc.strerror}")
            if meta.get("acl"):
                try:
                    _set_acl_text(target, meta["acl"])
                except OSError as exc:
                    problems.append(f"ACL: {exc.strerror}")

            try:
                os.utime(target, (meta["atime"], meta["mtime"]))
            except (OSError, AttributeError):
                pass
        return problems

    def set_dirs_metadata(self, snap_name: str, dir_entries: list) -> None:
        """Apply metadata for multiple directories in one call.

        dir_entries is a list of (rel_path, meta) tuples.
        Sorts deepest-first internally so tree/ directory mtimes
        are not clobbered by later operations.
        """
        self.check_writable(snap_name)
        if self.mode == "pack":
            return []
        # Returns [rel_path, problem] of each one whose metadata could
        # not be stored, see set_entry_metadata(), and goes on with the
        # rest. Not raised: the client knows the paths behind rel_path,
        # we have them encrypted only.
        failed = []
        for rel_path, meta in sorted(dir_entries, key=lambda e: e[0], reverse=True):
            problems = self.set_entry_metadata(snap_name, rel_path, meta)
            if problems:
                failed.append([rel_path, "; ".join(problems)])
        return failed

    def entry_from_index(self, snap_name: str, rel_path: str) -> Optional[dict]:
        """Build the entry info from the snap-index. Returns None if absent."""
        parsed = self._snap_index_get_parsed(snap_name, rel_path)
        if parsed is None:
            return None
        result = {
            "mode": parsed["mode"],
            "uid": parsed["uid"],
            "gid": parsed["gid"],
            "mtime": parsed["mtime"],
            "acl": parsed.get("acl"),
            "default_acl": parsed.get("default_acl"),
            "xattrs": parsed.get("xattrs"),
        }
        if parsed["type"] == "file":
            result["type_line"] = f"{parsed['size']} {parsed['mtime']!r}"
            result["file_size"] = parsed["size"]
            result["file_mtime"] = parsed["mtime"]
            result["chunk_hashes"] = parsed.get("chunk_hashes", [])
        elif parsed["type"] == "dir":
            result["type_line"] = "DIR"
        else:
            result["type_line"] = parsed["type"].upper()
        return result

    def get_entry_full(self, snap_name: str, rel_path: str) -> Optional[dict]:
        """Read all info for an entry in one shot.

        Non-directories carry their metadata in their tree/ entry, which is
        per snapshot, so that is one lstat plus one ACL read plus the file.
        A directory in tree/ is shared by all snapshots and thus carries the
        metadata of the last backup, so its metadata comes from the index --
        one lookup, no filesystem access.

        Returns a dict with mode, uid, gid, mtime, acl, default_acl, xattrs
        and, for regular files, file_size, file_mtime, chunk_hashes.  Returns
        None if the entry is not part of this snapshot.
        """
        if self.mode == "pack":
            # Pack mode: O(1) index lookup
            return self.entry_from_index(snap_name, rel_path)

        tree_path = self._tree_entry_path(rel_path, snap_name)
        if not os.path.lexists(tree_path):
            # A directory, or not part of this snapshot.
            return self.entry_from_index(snap_name, rel_path)
        entry_path = tree_path
        try:
            st = os.lstat(entry_path)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
        acl = _read_tree_acl(entry_path)
        result = {
            "mode": st.st_mode,
            "uid": st.st_uid,
            "gid": st.st_gid,
            "mtime": st.st_mtime,
            "acl": acl,
            "default_acl": None,
        }
        lines = self._read_gz(entry_path).strip().split("\n")
        if len(lines) >= 2:
            type_line = lines[1]
            result["type_line"] = type_line
            if type_line and type_line[0].isdigit():
                header = type_line.split()
                result["file_size"] = int(header[0])
                result["file_mtime"] = float(header[1]) if len(header) > 1 else st.st_mtime
                result["chunk_hashes"] = [h for h in lines[2:] if h] if len(lines) > 2 else []
        return result

    # A file without chunks, mode, owner or ACL.
    _FALLBACK_ENTRY = (_SNAP_HEADER.pack(0, 0, 0, 0, 0, 0.0, 0.0, 0.0)
                    + struct.pack('>I', 5) + struct.pack('>IB', 0, 0)
                    + struct.pack('>I', 0))

    def link_entry(self, from_snap: str, to_snap: str, rel_path: str,
                   is_dir: bool = None, index_val: bytes = None,
                   meta: dict = None) -> bool:
        """Link an entry from one snapshot to another (for unchanged entries).

        For directories: ensures the tree/ dir exists; there is nothing to
        link, their metadata is in the index.
        For non-dirs: hardlinks the tree/ file.
        Returns True on success, False if source doesn't exist.

        index_val:  raw binary index value to copy into the new snapshot's index.
        meta:       dict to build index entry from (used when metadata changed).
        If neither is given, a minimal fallback entry is written.
        """
        # Only where it goes. Where it comes from is somebody else's
        # finished snapshot -- that is the whole point of linking.
        self.check_writable(to_snap)
        self._safe_rel_path(rel_path)
        if self.mode == "pack":
            # Pack mode: no hardlinks, only write index entry
            self.file_count += 1
            if index_val is not None:
                val = index_val
            elif meta is not None:
                idx_meta = dict(meta)
                idx_meta["rel_path"] = rel_path
                val = self._build_index_entry(idx_meta)
            else:
                val = self._FALLBACK_ENTRY
            self._snap_index_put(to_snap, rel_path, val)
            return True

        if is_dir is None:
            # Determine type from index_val if available
            if index_val:
                parsed = self._parse_index_entry(index_val)
                is_dir = parsed is not None and parsed["type"] == "dir"
            else:
                # Fall back to checking tree/ path
                src_tree = self._tree_entry_path(rel_path, from_snap)
                is_dir = not os.path.lexists(src_tree)

        if is_dir:
            # Ensure tree/ directory exists (shared across snapshots). There
            # is nothing to link: the metadata of a directory is in the index.
            tree_dir_path = os.path.join(str(self.tree_dir), rel_path) if rel_path != "." else str(self.tree_dir)
            self._ensure_in_tree(tree_dir_path)
            os.makedirs(tree_dir_path, exist_ok=True)
        else:
            # Hardlink tree/ entry: old snap → new snap
            src_tree = self._tree_entry_path(rel_path, from_snap)
            dst_tree = self._tree_entry_path(rel_path, to_snap)
            self._ensure_in_tree(src_tree)
            self._ensure_in_tree(dst_tree)
            if not os.path.lexists(src_tree):
                return False
            os.makedirs(os.path.dirname(dst_tree), exist_ok=True)
            os.link(src_tree, dst_tree)

        self.file_count += 1

        # Append to snap-index
        if index_val is not None:
            val = index_val
        elif meta is not None:
            idx_meta = dict(meta)
            idx_meta["rel_path"] = rel_path
            val = self._build_index_entry(idx_meta)
        else:
            val = self._FALLBACK_ENTRY
        self._snap_index_put(to_snap, rel_path, val)

        return True


    def link_unchanged_entries(self, from_snap: str, to_snap: str,
                              entries: list) -> int:
        """Server-side batch fast path: link multiple unchanged entries at once.

        entries is a list of (rel_path, is_dir) tuples.

        For each entry:
        - Adds the new snapshot's snap_id to the existing entry in the shared index
        - For tree mode: hardlinks the tree/ file of a non-directory, and
          makes sure the tree/ directory of a directory exists

        Returns the number of successfully linked entries.
        """
        # Only where they go, see link_entry().
        self.check_writable(to_snap)
        linked = 0

        if self.mode == "pack":
            for rel_path, is_dir in entries:
                self.file_count += 1
                self._snap_index_link(to_snap, rel_path, from_snap=from_snap)
                linked += 1
        else:
            for rel_path, is_dir in entries:
                self._safe_rel_path(rel_path)
                if is_dir:
                    tree_dir_path = os.path.join(str(self.tree_dir), rel_path) if rel_path != "." else str(self.tree_dir)
                    self._ensure_in_tree(tree_dir_path)
                    os.makedirs(tree_dir_path, exist_ok=True)
                else:
                    src_tree = self._tree_entry_path(rel_path, from_snap)
                    dst_tree = self._tree_entry_path(rel_path, to_snap)
                    self._ensure_in_tree(src_tree)
                    self._ensure_in_tree(dst_tree)
                    if not os.path.lexists(src_tree):
                        continue
                    os.makedirs(os.path.dirname(dst_tree), exist_ok=True)
                    os.link(src_tree, dst_tree)

                self.file_count += 1
                self._snap_index_link(to_snap, rel_path, from_snap=from_snap)
                linked += 1

        return linked


    def _parse_entry(self, snap_name, rel_path, val, filter_path, full):
        """Parse a binary index value into an entry dict. Returns None on parse error."""
        parsed = self._parse_index_entry(val)
        if parsed is None:
            return None

        entry = {
            "rel_path": rel_path,
            "type": parsed["type"],
            "mode": parsed["mode"],
            "uid": parsed["uid"],
            "gid": parsed["gid"],
            "size": parsed["size"],
            "mtime": parsed["mtime"],
            "symlink_target": parsed.get("symlink_target"),
            "link_target": parsed.get("link_target"),
        }
        if "devmajor" in parsed:
            entry["devmajor"] = parsed["devmajor"]
            entry["devminor"] = parsed["devminor"]

        if full:
            # A directory has no per snapshot entry on disk, so everything
            # about it comes from the index. For the rest the tree/ entry is
            # the source: its ACL is a real ACL there, and only it knows the
            # chunk hashes.
            entry["atime"] = parsed.get("atime", 0.0)
            entry["acl"] = parsed.get("acl")
            entry["default_acl"] = parsed.get("default_acl")
            entry["xattrs"] = parsed.get("xattrs")
            entry["chunk_hashes"] = []
            if parsed["type"] == "file":
                entry["chunk_hashes"] = parsed.get("chunk_hashes", [])
            if self.get_mode() != "pack" and parsed["type"] != "dir":
                entry_path = self._tree_entry_path(rel_path, snap_name)
                st = os.lstat(entry_path)
                entry["atime"] = st.st_atime
                entry["acl"] = _read_tree_acl(entry_path)
                if parsed["type"] == "file":
                    lines = self._read_gz(entry_path).strip().split("\n")
                    entry["chunk_hashes"] = [h for h in lines[2:] if h] if len(lines) > 2 else []

        return entry

    # -- cursor-based entry iteration (session kept open) --

    def open_entry_cursor(self, snap_name: str, filter_path: Optional[str] = None,
                          full: bool = False, children: bool = False) -> None:
        """Open a cursor for iterating over snapshot entries.

        The cursor stays open until close_entry_cursor() is called.
        Use next_entries(count) to read chunks. With children only the
        directory and what is directly in it, see _iter_children().
        """
        self.close_entry_cursor()
        if filter_path is not None:
            filter_path = filter_path.strip("/")

        # Open DB first so _resolve_snap_id can use it. We only read here, so
        # a read-only connection does: that is what a restore mount has.
        db = self._snap_db
        if db is None:
            db = self._open_snap_db(readonly=True)
        if db is None:
            raise FileNotFoundError(f"Snapshot not found: {snap_name}")

        snap_id = self._resolve_snap_id(snap_name)
        if snap_id == 0:
            raise FileNotFoundError(f"Snapshot not found: {snap_name}")

        # A real SQLite cursor: the rows are read as they are needed instead
        # of building the whole result of a snapshot in memory first.
        if children:
            # A generator closes like a cursor does.
            cursor = self._iter_children(db, snap_id, filter_path)
            self._entry_cursor_results = cursor
        else:
            if filter_path is not None:
                cursor = db.execute(self._SNAP_ITER_FILTER_SQL,
                                    (snap_id,
                                    filter_path,
                                    filter_path + "/",
                                    filter_path + "/\xff\xff\xff\xff"))
            else:
                cursor = db.execute(self._SNAP_ITER_SQL, (snap_id,))
            self._entry_cursor_results = self._iter_latest_per_key(cursor)

        self._entry_cursor_cur = cursor
        self._entry_cursor_snap = snap_name
        self._entry_cursor_snap_id = snap_id
        self._entry_cursor_filter = filter_path
        self._entry_cursor_full = full

    def next_entries(self, count: int = 10000) -> list:
        """Read the next `count` entries from the open cursor.

        Returns an empty list when exhausted.
        """
        if self._entry_cursor_cur is None:
            return []

        snap_name = self._entry_cursor_snap
        full = self._entry_cursor_full
        filter_path = self._entry_cursor_filter
        entries = []

        for rel_path, entry_data in self._entry_cursor_results:
            entry = self._parse_entry(snap_name, rel_path, entry_data, filter_path, full)
            if entry is not None:
                entries.append(entry)
            if len(entries) >= count:
                break

        if not entries:
            self.close_entry_cursor()

        return entries

    def close_entry_cursor(self) -> None:
        """Close the entry cursor."""
        if getattr(self, '_entry_cursor_cur', None) is not None:
            try:
                self._entry_cursor_cur.close()
            except sqlite3.Error:
                pass
            self._entry_cursor_cur = None
        self._entry_cursor_results = None
        self._entry_cursor_snap = None
        self._entry_cursor_snap_id = None
        self._entry_cursor_filter = None
        self._entry_cursor_full = None

    def iter_entries(self, snap_name: str, filter_path: Optional[str] = None,
                     full: bool = False):
        """Yield entry dicts one by one. For local use (no protocol)."""
        self.open_entry_cursor(snap_name, filter_path, full)
        try:
            while True:
                batch = self.next_entries(10000)
                if not batch:
                    break
                yield from batch
        finally:
            self.close_entry_cursor()

    def list_snapshots(self) -> list:
        """Return list of snapshot info dicts."""
        if not self.snapshots_dir.exists():
            return []

        result = []
        for snap in sorted(p for p in self.snapshots_dir.iterdir() if p.is_dir()):
            ts = datetime.fromtimestamp(snap.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")
            complete = self.is_complete(snap.name)
            running = self.is_running(snap.name)
            running_since = None
            if running:
                pidfile = snap / "running"
                try:
                    running_since = datetime.fromtimestamp(
                        pidfile.stat().st_ctime).strftime("%Y-%m-%d %H:%M:%S")
                except OSError:
                    pass

            # Read stats from complete file if available.
            stats = self.read_complete_stats(snap.name)
            file_count = stats.get("files", 0)
            inode_count = stats.get("inodes", 0)
            start_time = stats.get("start_time", "")
            end_time = stats.get("end_time", "")

            # Calculate duration from start_time and end_time.
            duration = ""
            if start_time and end_time:
                try:
                    fmt = "%Y-%m-%d %H:%M:%S"
                    dt_start = datetime.strptime(start_time, fmt)
                    dt_end = datetime.strptime(end_time, fmt)
                    elapsed = int((dt_end - dt_start).total_seconds())
                    if elapsed < 0:
                        elapsed = 0
                    hours, rem = divmod(elapsed, 3600)
                    minutes, seconds = divmod(rem, 60)
                    if hours:
                        duration = f"{hours}h {minutes:02d}m {seconds:02d}s"
                    elif minutes:
                        duration = f"{minutes}m {seconds:02d}s"
                    else:
                        duration = f"{seconds}s"
                except (ValueError, TypeError):
                    pass

            total_bytes = stats.get("total_bytes", 0)
            stored_bytes = stats.get("stored_bytes", 0)

            result.append({
                "name": snap.name,
                "files": file_count,
                "inodes": inode_count,
                "created": ts,
                "start_time": start_time,
                "end_time": end_time,
                "duration": duration,
                "total_bytes": total_bytes,
                "stored_bytes": stored_bytes,
                "not_backed_up": stats.get("not_backed_up", 0),
                "complete": complete,
                "running": running,
                "running_since": running_since,
            })
        return result

    def _remove_snapshot(self, snap_name: str) -> None:
        """Remove a snapshot's tree/ entries, snap directory, and snap-index entries."""
        snap_dir = self.snap_dir(snap_name)
        if not snap_dir.exists():
            raise FileNotFoundError(f"Snapshot not found: {snap_name}")

        # Remove tree/ entries for non-dir entries using the index
        if self.mode != "pack":
            for rel_path, val in self._iter_snap_index(snap_name):
                parsed = self._parse_index_entry(val)
                if parsed is None or parsed["type"] == "dir":
                    continue
                tree_path = self._tree_entry_path(rel_path, snap_name)
                try:
                    os.unlink(tree_path)
                except OSError:
                    pass
                parent = os.path.dirname(tree_path)
                while parent != str(self.tree_dir):
                    try:
                        os.rmdir(parent)
                    except OSError:
                        break
                    parent = os.path.dirname(parent)

        # Remove snap_id from shared snap-index
        self._remove_snap_from_index(snap_name)

        # Remove snapshot directory (complete + running + chunks)
        shutil.rmtree(snap_dir)

    def _remove_snap_from_index(self, snap_name: str) -> None:
        """Remove a snapshot from the snap-index."""
        db_path = self._snap_index_db_path()
        if not os.path.exists(db_path):
            self._snap_id_cache.pop(snap_name, None)
            return
        snap_id = self._resolve_snap_id(snap_name)
        db = sqlite3.connect(db_path)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=NORMAL")
        try:
            self._drop_entry_index(db)
            if snap_id != 0:
                self._delete_snap_entries(db, snap_id)
            db.execute("DELETE FROM snap_meta WHERE snap_name=?", (snap_name,))
            db.commit()
        finally:
            db.close()

        self._snap_id_cache.pop(snap_name, None)

    @staticmethod
    def _delete_snap_entries(db, snap_id: int) -> int:
        """Delete the rows of one snapshot and the entries only it had.

        Everything goes by the primary key (snap_id, entry_id), there is no
        index by entry (see _drop_entry_index()). An unchanged file keeps
        its entry from one snapshot to the next, so nearly every entry of
        the snapshot is in the one before or the one after it: two lookups
        each take those out. What is left is looked up in every other
        snapshot, so an entry that skipped a snapshot is kept as well.
        Returns the number of entries deleted.
        """
        others = [row[0] for row in db.execute(
                    "SELECT snap_id FROM snap_meta WHERE snap_id<>? ORDER BY snap_id",
                    (snap_id,))]
        prev_id = max((x for x in others if x < snap_id), default=None)
        next_id = min((x for x in others if x > snap_id), default=None)
        db.execute("CREATE TEMP TABLE IF NOT EXISTS orphan_candidates "
                    "(entry_id INTEGER PRIMARY KEY)")
        db.execute("DELETE FROM orphan_candidates")
        db.execute("INSERT INTO orphan_candidates SELECT entry_id FROM snap_entries "
                    "WHERE snap_id=?", (snap_id,))
        db.execute("DELETE FROM snap_entries WHERE snap_id=?", (snap_id,))
        db.execute("DELETE FROM orphan_candidates WHERE "
                    "EXISTS (SELECT 1 FROM snap_entries se WHERE se.snap_id=? "
                    "AND se.entry_id=orphan_candidates.entry_id) "
                    "OR EXISTS (SELECT 1 FROM snap_entries se WHERE se.snap_id=? "
                    "AND se.entry_id=orphan_candidates.entry_id)",
                    (prev_id, next_id))
        # IN, not a join with snap_meta: SQLite would answer the join by
        # walking all of snap_entries for every candidate.
        db.execute("DELETE FROM orphan_candidates WHERE EXISTS "
                    "(SELECT 1 FROM snap_entries se WHERE se.snap_id IN "
                    "(SELECT snap_id FROM snap_meta WHERE snap_id<>?) "
                    "AND se.entry_id=orphan_candidates.entry_id)", (snap_id,))
        cur = db.execute("DELETE FROM entries WHERE entry_id IN "
                    "(SELECT entry_id FROM orphan_candidates)")
        deleted = cur.rowcount
        db.execute("DELETE FROM orphan_candidates")
        return deleted

    def delete_snapshot(self, snap_name: str) -> int:
        """Delete a snapshot and run GC.  Returns number of orphaned blocks removed."""
        self.lock_repo()
        self.load_pack_index()
        try:
            return self._delete_snapshot_locked(snap_name)
        finally:
            self.unlock_repo()

    def _build_live_bloom(self, exclude_set: set = None):
        """Build a Bloom filter containing all chunk IDs from live snapshots.

        Returns a Bloom filter, or None if there are no live snapshots.
        Uses pack-index entry count as size estimate for the filter.
        """
        from rbloom import Bloom
        if not self.snapshots_dir.exists():
            return None
        excl = exclude_set or set()
        snaps = [s.name for s in self.snapshots_dir.iterdir()
                 if s.is_dir() and s.name not in excl]
        if not snaps:
            return None
        # Use pack-index entry count as upper bound for bloom filter size
        row = self._pack_db.execute("SELECT COUNT(*) FROM pack_index").fetchone()
        num_entries = row[0] if row[0] > 0 else 1
        bloom = Bloom(num_entries, 0.01)
        for snap in snaps:
            # Not iter_chunks_file(): a missing or damaged chunks file
            # of a snapshot we keep would get its blocks deleted.
            for h in self._iter_live_chunks(snap):
                bloom.add(h)
                self._progress()
        return bloom

    def _delete_snapshot_locked(self, snap_name: str) -> int:
        """Internal delete — caller must hold the lock."""
        logger.info("Deleting snapshot '%s' ...", snap_name)
        chunks_path = self.snap_chunks_path(snap_name)
        has_chunks = chunks_path.exists()
        # Build Bloom filter of live hashes from all OTHER snapshots
        bloom = self._build_live_bloom(exclude_set={snap_name})

        # Find orphaned hashes: in dead snapshot but not in any live snapshot
        orphaned = set()
        if has_chunks:
            if bloom is not None:
                for h in self.iter_chunks_file(snap_name):
                    if h not in bloom:
                        orphaned.add(h)
            else:
                # No other snapshots — all hashes are orphaned
                for h in self.iter_chunks_file(snap_name):
                    orphaned.add(h)

        self._remove_snapshot(snap_name)

        if not orphaned:
            logger.info("GC done: 0 orphaned blocks removed")
            return 0

        self._gc_remove_from_index(orphaned)
        logger.info("GC done: %d orphaned blocks removed. "
                    "Run 'repack' to reclaim disk space.", len(orphaned))
        return len(orphaned)

    @staticmethod
    def _parse_snap_date(name: str):
        """Try to extract a datetime from a snapshot name.

        Supports formats like:
          2026-03-06T12:30:00   (ISO)
          2026-03-06_12-30-00   (default backup naming)
          2026-03-06_12-30      (no seconds)
          2026-03-06            (date only)
        Returns datetime or None.
        """
        import re
        # Normalize: replace underscores with T, dashes in time part with colons
        # Try progressively shorter formats
        s = name.strip()
        for fmt in ("%Y-%m-%dT%H:%M:%S",
                     "%Y-%m-%dT%H-%M-%S",
                     "%Y-%m-%d_%H-%M-%S",
                     "%Y-%m-%d_%H-%M",
                     "%Y-%m-%dT%H:%M",
                     "%Y-%m-%d"):
            try:
                return datetime.strptime(s, fmt)
            except ValueError:
                continue
        # Try matching a date prefix (name might have extra suffix)
        m = re.match(r"(\d{4}-\d{2}-\d{2})", s)
        if m:
            try:
                return datetime.strptime(m.group(1), "%Y-%m-%d")
            except ValueError:
                pass
        return None

    def _read_retention_file(self, name: str) -> int:
        """Read a retention value from a file in the repository root.

        Returns the integer value from the file, or 0 if the file
        does not exist or cannot be parsed.
        """
        path = self.root / name
        if not path.exists():
            return 0
        try:
            return int(path.read_text().strip())
        except (ValueError, OSError):
            return 0

    def apply_retention(self, daily: int = None, weekly: int = None,
                        monthly: int = None, dry_run: bool = False,
                        now: datetime = None) -> list:
        """Delete snapshots that fall outside the retention policy.

        Keeps every snapshot of the last ``daily`` calendar days, then
        the newest snapshot of each of the ``weekly`` ISO weeks and the
        ``monthly`` months before them, see _retention_keep(). Any
        snapshot none of them keeps is deleted.

        If daily/weekly/monthly are not passed (None), values are read
        from .daily/.weekly/.monthly files in the repository root.
        A missing file means 0: that level keeps nothing. With all three
        at 0 nothing is deleted.

        now is the time the days are counted from, the current time if
        not given.

        Returns the list of deleted snapshot names.
        """
        if daily is None:
            daily = self._read_retention_file(".daily")
        if weekly is None:
            weekly = self._read_retention_file(".weekly")
        if monthly is None:
            monthly = self._read_retention_file(".monthly")
        self.lock_repo()
        self.load_pack_index()
        try:
            return self._apply_retention_locked(daily, weekly, monthly, dry_run,
                                                now=now)
        finally:
            self.unlock_repo()

    @staticmethod
    def _retention_keep(entries, daily: int, weekly: int, monthly: int,
                        today) -> set:
        """Return the names of the snapshots the retention keeps.

        entries are (name, datetime) pairs, newest first. Everything is
        counted in calendar days, weeks and months from today, and each
        level starts where the one before ends:

        - daily=N:   all snapshots of the last N days, today included.
        - weekly=M:  the newest snapshot of each ISO week, for the M
                     weeks before the week the daily window starts in.
        - monthly=L: the newest snapshot of each month, for the L months
                     before the month the weekly window starts in.

        The week a window starts in belongs to both: it gets no weekly
        snapshot when it has a daily one, but its newest is kept when it
        has none -- otherwise a week backed up Monday to Friday, with the
        window starting on its Saturday, would lose Friday now and be a
        weekly week without a snapshot next week. The same goes for the
        month the weekly window starts in.

        A level set to 0 is left out, and the next one starts where it
        would have. A snapshot dated after today is kept: the clock of
        whoever named it was ahead, and that is no reason to delete it.

        It used to count days, weeks and months that have a snapshot. A
        day without one did not count, so every failed backup moved the
        window one day further back: daily=30 kept 42 days on a server
        that had missed twelve. And the week the daily window ended in
        got a weekly snapshot on top of its daily ones.
        """
        keep = set()
        # Monday of the week of a day, and a month as one number.
        def week_of(day):
            return day - timedelta(days=day.weekday())

        def month_of(day):
            return day.year * 12 + day.month - 1

        # Where the daily window starts: the first day it covers.
        daily_start = today - timedelta(days=daily - 1) if daily > 0 \
                    else today + timedelta(days=1)
        # Weeks from here on back are the weekly ones.
        weekly_end = week_of(daily_start) if daily > 0 \
                    else week_of(today) + timedelta(days=7)
        weekly_start = weekly_end - timedelta(days=7 * weekly)
        # Months from here on back are the monthly ones.
        if weekly > 0:
            monthly_end = month_of(weekly_start)
        elif daily > 0:
            monthly_end = month_of(daily_start)
        else:
            monthly_end = month_of(today) + 1
        monthly_start = monthly_end - monthly

        # Weeks and months that have a snapshot we keep. Entries are
        # newest first, so the first one kept of a week or a month is
        # its newest.
        kept_weeks = set()
        kept_months = set()

        def take(name, week, month):
            keep.add(name)
            kept_weeks.add(week)
            kept_months.add(month)

        for name, dt in entries:
            day = dt.date()
            week = week_of(day)
            month = month_of(day)
            if day > today or day >= daily_start:
                take(name, week, month)
            elif weekly > 0 and weekly_start <= week <= weekly_end \
                    and week not in kept_weeks:
                take(name, week, month)
            elif monthly > 0 and monthly_start <= month <= monthly_end \
                    and month not in kept_months:
                take(name, week, month)
        return keep

    def _apply_retention_locked(self, daily, weekly, monthly, dry_run,
                                now=None):
        snaps = self.list_snapshots()
        if not snaps:
            return []

        # If no retention configured at all, nothing to do.
        if not daily and not weekly and not monthly:
            return []

        # Build (name, datetime) pairs sorted newest-first.
        entries = []
        for s in snaps:
            name = s["name"]
            if not s["complete"]:
                # A backup that broke off half way. Counting it would let
                # it take the slot of the day and push out a snapshot
                # somebody could actually restore from -- and deleting it
                # here is not this method's business either. It is left
                # alone in both directions.
                logger.warning("Ignoring incomplete snapshot: %s", name)
                continue
            dt = self._parse_snap_date(name)
            if dt is None:
                logger.warning("Cannot parse date from snapshot name '%s', keeping it", name)
                continue
            entries.append((name, dt))
        entries.sort(key=lambda e: e[1], reverse=True)

        if now is None:
            now = datetime.now()
        keep = self._retention_keep(entries, daily, weekly, monthly,
                                    now.date())

        deleted = []
        to_delete = []
        for name, _unused_dt in entries:
            if name not in keep:
                if dry_run:
                    logger.info("Retention: would delete snapshot '%s'", name)
                    deleted.append(name)
                else:
                    to_delete.append(name)

        if to_delete:
            # Build Bloom filter from snapshots we're keeping
            exclude_set = set(to_delete)
            bloom = self._build_live_bloom(exclude_set)
            # Stream dead hashes and find orphaned
            orphaned = set()
            for name in to_delete:
                logger.info("Retention: deleting snapshot '%s'", name)
                for h in self.iter_chunks_file(name):
                    if bloom is None or h not in bloom:
                        orphaned.add(h)
                    self._progress()
                self._remove_snapshot(name)
                self._progress()
                deleted.append(name)
            if orphaned:
                self._gc_remove_from_index(orphaned)
                logger.info("Retention GC: %d orphaned blocks removed.",
                            len(orphaned))
                saved = self._repack_locked()
                if saved:
                    logger.info("Repack: reclaimed %d bytes.", saved)

        return deleted

    def gc_orphaned_blocks(self) -> int:
        """Remove blocks from pack index not referenced by any snapshot.

        Fully empty pack files are deleted; partially empty packs
        keep their dead space until repack is run.
        """
        self.lock_repo()
        self.load_pack_index()
        try:
            return self._gc_orphaned_blocks_locked()
        finally:
            self.unlock_repo()

    def _gc_orphaned_blocks_locked(self) -> int:
        # Build Bloom filter of all live hashes
        bloom = self._build_live_bloom(set())
        # Scan pack index, find hashes not in live set
        orphaned = set()
        for row in self._pack_db.execute("SELECT hash FROM pack_index"):
            h = row[0]
            if bloom is None or h not in bloom:
                orphaned.add(h)
            self._progress()

        if not orphaned:
            return 0

        self._gc_remove_from_index(orphaned)
        return len(orphaned)

    def _gc_remove_from_index(self, orphaned: set) -> None:
        """Remove orphaned hashes from pack index, delete fully empty packs."""
        # Build pack -> hashes mapping
        pack_hashes = {}
        for h, pid in self._pack_db.execute("SELECT hash, pack_id FROM pack_index"):
            pack_hashes.setdefault(pid, set()).add(h)
            self._progress()

        # Delete orphaned entries
        self._pack_db.executemany(
            "DELETE FROM pack_index WHERE hash=?",
            [(h,) for h in orphaned])

        # Update commit marker
        surviving_pids = set()
        for pid, hashes in pack_hashes.items():
            if not hashes.issubset(orphaned):
                surviving_pids.add(pid)

        if not surviving_pids:
            self._pack_db.execute("DELETE FROM pack_meta WHERE key='last_commit'")
        else:
            max_pid = max(surviving_pids)
            pack_path = self._pack_path(max_pid)
            pack_size = pack_path.stat().st_size if pack_path.exists() else 0
            self._pack_db.execute(
                "INSERT OR REPLACE INTO pack_meta (key, value) VALUES (?, ?)",
                ('last_commit', struct.pack('>IQ', max_pid, pack_size)))

        self._pack_db.commit()

        # Delete fully empty pack files + empty bucket dirs
        for pid, hashes in pack_hashes.items():
            if hashes.issubset(orphaned):
                p = self._pack_path(pid)
                p.unlink(missing_ok=True)
                try:
                    p.parent.rmdir()
                except OSError:
                    pass

    def compact(self) -> dict:
        """Compact databases to reclaim disk space. Returns bytes saved per DB."""
        self.lock_repo()
        try:
            return self._compact_locked()
        finally:
            self.unlock_repo()

    def _compact_locked(self) -> dict:
        """Compact SQLite databases to reclaim disk space."""
        result = {}
        for name, path in [('snap_index', self._snap_index_db_path()),
                           ('pack_index', self._pack_index_path())]:
            if os.path.exists(path):
                # Close active connection if it's the pack db
                if name == 'pack_index' and self._pack_db is not None:
                    self._pack_db.commit()
                    self._pack_db.close()
                    self._pack_db = None
                old_size = os.path.getsize(path)
                db = sqlite3.connect(path)
                try:
                    db.execute("VACUUM")
                finally:
                    db.close()
                new_size = os.path.getsize(path)
                result[name] = old_size - new_size
                # Reopen pack db if we closed it
                if name == 'pack_index':
                    self._open_pack_db()
        return result

    def repair(self) -> dict:
        """Repair snap-index: remove orphaned entries not referenced by any snapshot.

        Returns dict with count of removed orphans.
        """
        self.lock_repo()
        try:
            return self._repair_locked()
        finally:
            self.unlock_repo()

    def _repair_locked(self) -> dict:
        db_path = self._snap_index_db_path()
        if not os.path.exists(db_path):
            return {"orphans": 0}
        # Remove entries no snapshot references any more, and membership rows
        # whose snapshot or entry is gone.
        db = sqlite3.connect(db_path)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=NORMAL")
        try:
            self._drop_entry_index(db)
            total = db.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
            db.execute("DELETE FROM snap_entries WHERE snap_id NOT IN "
                    "(SELECT snap_id FROM snap_meta)")
            db.execute("DELETE FROM snap_entries WHERE NOT EXISTS "
                    "(SELECT 1 FROM entries e WHERE e.entry_id = snap_entries.entry_id)")
            # NOT IN reads snap_entries once into a temporary index. NOT
            # EXISTS would read all of it for every entry: there is no index
            # by entry (see _drop_entry_index()).
            cur = db.execute("DELETE FROM entries WHERE entry_id NOT IN "
                    "(SELECT entry_id FROM snap_entries)")
            orphans = cur.rowcount
            db.commit()
            logger.info("Repair: %d orphaned entries removed (of %d total)",
                        orphans, total)
            return {"orphans": orphans}
        finally:
            db.close()

    def repack(self) -> int:
        """Rewrite partially-dead packs to reclaim space. Returns bytes saved."""
        self.lock_repo()
        self.load_pack_index()
        try:
            return self._repack_locked()
        finally:
            self.unlock_repo()

    def _progress(self) -> None:
        """ Say that we are still working, if anybody set that up.

        Called from inside the loops of the long running commands --
        retention, gc, repack -- and often: the one who gets this
        decides how often something really goes out (every 30s, see
        OTPmeServer1.send_keepalive()).

        A failure here means the other side is gone. The work goes on
        regardless, it holds the repository lock and finishing it is
        better than leaving it half done, so this stops trying and says
        so once.
        """
        if self.progress is None:
            return
        try:
            self.progress()
        except Exception as e:
            self.progress = None
            logger.warning("Nobody is listening any more, going on without "
                        "saying so: %s", e)

    @staticmethod
    def _fsync_dir(path) -> None:
        """ Make a directory entry durable.

        A file that is written and synced can still be missing after a
        power cut if the entry that names it never reached the disk.
        """
        fd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _repack_locked(self) -> int:
        """Rewrite packs that contain dead entries.

        Every pack is written to one of its own and the index is then
        pointed at it; the old pack goes once that is committed. So
        every place this can be interrupted costs nothing:

            before the commit   the index still describes the old pack,
                                which was not touched. The new file is
                                left over and holds nothing anybody
                                asks for.
            after the commit    the index describes the new pack, which
                                is whole and on disk. The old one is
                                left over.

        It used to replace each pack where it stood and update the
        index for all of them at the end, in one transaction. An abort
        in between -- the next pack failing, no room, a kill -- left
        the index pointing at offsets in files that had been rewritten
        under it. Every block there decrypts to nothing, and that is
        every snapshot that used them. See data_loss_review, finding 2.
        """
        # An append of this session would be lost: the pack it writes to
        # is left behind here, and its file descriptor would go on
        # writing into a file nobody reads any more.
        #
        # Between processes that cannot happen. lock_repo() holds an
        # exclusive, non blocking flock on <repo>/.lock for the whole
        # run of a backup just as of a repack, so a backup that starts
        # meanwhile does not wait: lock_repo() raises ObjectLocked, and
        # the one backupd started comes back a few minutes later instead
        # of calling itself failed (BackupDaemon.start_backup()). That
        # holds through backupd too: the daemon takes the same flock when
        # a client asks for it and gives it back on unlock_repo, and
        # flock belongs to the open file, so even two BackupServer
        # objects in one process shut each other out.
        #
        # What the lock does not cover is a second call on the same
        # object: it counts reentrant calls and takes no new flock for
        # them. This is for that case.
        self._seal_active_pack()

        # Two passes over the index instead of holding all of it: the
        # first only adds up what is live per pack, the second fetches
        # the rows of the packs that have dead space. Holding every row
        # took 3.6 GB for 14.7 million blocks (measured 2026-11-20), on
        # a backup server with 5 GB, and left no page cache for the
        # updates below.
        live_size_by_pack = {}
        for pid, length in self._pack_db.execute(
                "SELECT pack_id, length FROM pack_index"):
            live_size_by_pack[pid] = live_size_by_pack.get(pid, 0) + 68 + length
            self._progress()
        pack_sizes = {}
        for pid, live_size in live_size_by_pack.items():
            pack_path = self._pack_path(pid)
            if not pack_path.exists():
                continue
            pack_size = pack_path.stat().st_size
            if live_size >= pack_size:
                continue  # no dead space
            pack_sizes[pid] = pack_size
        live_by_pack = {pid: [] for pid in pack_sizes}
        for rowid, h, pid, offset, length in self._pack_db.execute(
                "SELECT rowid, hash, pack_id, offset, length FROM pack_index"):
            entries = live_by_pack.get(pid)
            if entries is not None:
                entries.append((h, offset, length, rowid))
            self._progress()

        saved = 0
        for pid, entries in live_by_pack.items():
            pack_path = self._pack_path(pid)
            pack_size = pack_sizes[pid]

            new_pid = self._next_pack_id()
            new_path = self._pack_path(new_pid)
            new_path.parent.mkdir(parents=True, exist_ok=True)
            updates = []  # (new_pid, new_offset, length, rowid, h)
            try:
                with open(pack_path, 'rb') as src, open(new_path, 'wb') as dst:
                    new_offset = 0
                    for h, offset, length, rowid in sorted(entries, key=lambda e: e[1]):
                        record_len = 68 + length
                        src.seek(offset)
                        entry_data = src.read(record_len)
                        # Both checked, because the index is not the
                        # truth here, the pack file is. An index entry
                        # that points somewhere else makes this read
                        # come back short or bring the wrong record,
                        # and writing that would shift every entry
                        # behind it -- an index that could have been
                        # rebuilt would have become lost data.
                        if len(entry_data) != record_len:
                            msg = _("Short read in pack {pid:06x} at offset {offset}: {got} of {want} bytes")
                            msg = msg.format(pid=pid, offset=offset,
                                            got=len(entry_data),
                                            want=record_len)
                            raise OTPmeException(msg)
                        stored_hash = entry_data[:64].decode('ascii',
                                                        errors='replace')
                        if stored_hash != h:
                            msg = _("Wrong block at offset {offset} of pack {pid:06x}: {stored} instead of {wanted}")
                            msg = msg.format(offset=offset, pid=pid,
                                            stored=stored_hash, wanted=h)
                            raise OTPmeException(msg)
                        dst.write(entry_data)
                        updates.append((new_pid, new_offset, length, rowid, h))
                        new_offset += record_len
                        self._progress()
                    dst.flush()
                    os.fsync(dst.fileno())
                self._fsync_dir(new_path.parent)
            except Exception:
                # Nothing points at it, so it would only take up room.
                try:
                    new_path.unlink()
                except OSError:
                    pass
                raise
            # By rowid and in its order, not by hash. A lookup by hash
            # goes through the hash index and then to the row, and one
            # of the two is always hit at random: for the 761,000 blocks
            # of one pack that was 2.2 million reads, 60 seconds on an
            # SSD and hours on the disk of a backup server. By rowid the
            # hash index is not touched and the rows are read in order:
            # 2 seconds, 33,000 reads (measured 2026-11-20). The hash is
            # compared as well, so a row that is not the one we read is
            # not overwritten: rowids only change with a VACUUM, which
            # cannot run while we hold the repository lock.
            updates.sort(key=lambda u: u[3])
            cur = self._pack_db.executemany(
                "UPDATE pack_index SET pack_id=?, offset=?, length=? "
                "WHERE rowid=? AND hash=?", updates)
            if cur.rowcount != len(updates):
                self._pack_db.rollback()
                try:
                    new_path.unlink()
                except OSError:
                    pass
                msg = _("Pack index of pack {pid:06x} changed during repack: {got} of {want} entries updated")
                msg = msg.format(pid=pid, got=cur.rowcount, want=len(updates))
                raise OTPmeException(msg)
            self._pack_db.commit()
            # From here on nobody reads the old pack any more.
            try:
                pack_path.unlink()
            except OSError as e:
                logger.warning("Failed to remove repacked pack %06x: %s",
                            pid, e)
            saved += pack_size - new_offset

        if saved:
            max_pid = self._next_pack_id() - 1
            pack_path = self._pack_path(max_pid)
            pack_size = pack_path.stat().st_size if pack_path.exists() else 0
            self._pack_db.execute(
                "INSERT OR REPLACE INTO pack_meta (key, value) VALUES (?, ?)",
                ('last_commit', struct.pack('>IQ', max_pid, pack_size)))
            self._pack_db.commit()
            # The pack this session was appending to may be one of those
            # that just went. The next append has to choose again, and
            # _close_pack_db() must not write a marker from the old one.
            self._active_pack_id = None
            self._active_pack_size = 0
        return saved

    def rebuild_pack_index(self) -> int:
        """Rebuild pack index by scanning all pack-*.dat files. Returns entry count."""
        self.lock_repo()
        self.load_pack_index()
        try:
            return self._rebuild_pack_index_locked()
        finally:
            self.unlock_repo()

    def _rebuild_pack_index_locked(self) -> int:
        # Clear existing index
        self._pack_db.execute("DELETE FROM pack_index")
        self._pack_db.execute("DELETE FROM pack_meta")

        if not self.packs_dir.exists():
            self._pack_db.commit()
            return 0

        count = 0
        last_pid = -1
        last_offset = 0
        for bucket_dir in sorted(self.packs_dir.iterdir()):
            if not bucket_dir.is_dir():
                continue
            for pack_file in sorted(bucket_dir.iterdir()):
                name = pack_file.name
                if not (name.startswith("pack-") and name.endswith(".dat")):
                    continue
                try:
                    pid = int(name[5:-4], 16)
                except ValueError:
                    continue
                file_size = pack_file.stat().st_size
                offset = 0
                with open(pack_file, 'rb') as f:
                    while offset + 68 <= file_size:
                        f.seek(offset)
                        header = f.read(68)
                        if len(header) < 68:
                            break
                        h = header[:64].decode('ascii', errors='replace')
                        blob_len = struct.unpack('>I', header[64:68])[0]
                        if offset + 68 + blob_len > file_size:
                            break
                        self._pack_db.execute(
                            "INSERT OR IGNORE INTO pack_index "
                            "(hash, pack_id, offset, length) VALUES (?, ?, ?, ?)",
                            (h, pid, offset, blob_len))
                        count += 1
                        offset += 68 + blob_len
                if pid > last_pid:
                    last_pid = pid
                    last_offset = offset

        if last_pid >= 0:
            self._pack_db.execute(
                "INSERT OR REPLACE INTO pack_meta (key, value) VALUES (?, ?)",
                ('last_commit', struct.pack('>IQ', last_pid, last_offset)))
        self._pack_db.commit()
        return count


class _RestoreJob:
    """ One file of a restore: where it goes, its temporary file and the
    blocks that are on their way. """
    __slots__ = ("dst_entry", "entry", "tmp_path", "fh", "pending",
                "written", "error", "to_fetch", "block_size", "block_max",
                "closing", "replaced", "writer")

    def __init__(self, dst_entry, entry):
        self.dst_entry = dst_entry
        self.entry = entry
        self.tmp_path = None
        self.fh = None
        # Futures of the blocks being decrypted, in the order of the file.
        self.pending = collections.deque()
        self.written = 0
        self.error = None
        hashes = entry["chunk_hashes"]
        # Blocks not asked for yet.
        self.to_fetch = len(hashes)
        # What a block of it holds, about: for the window alone.
        self.block_size = entry.get("size", 0) // max(1, len(hashes)) + 1
        # What a block of it is as the server sends it, at most: for the
        # size of a request, see _RestorePipeline._fetch().
        self.block_max = min(entry.get("size", 0), CHUNK_SIZE) + BLOB_OVERHEAD
        # The writer closing it, see _RestorePipeline._close().
        self.closing = None
        self.replaced = False
        # What writes it, see _RestorePipeline.add().
        self.writer = None


class _InMainThread:
    """ A pool that runs each task at once, in submit(): the files of a
    restore that are not worth a thread (RESTORE_WRITE_THREAD_SIZE). The
    rest of _RestorePipeline sees a future either way. """
    @staticmethod
    def submit(fn, *args, **kwargs):
        future = concurrent.futures.Future()
        try:
            result = fn(*args, **kwargs)
        # Not BaseException: an interrupt is the main thread's, and the
        # restore stops for it (abort()).
        except Exception as e:
            future.set_exception(e)
        else:
            future.set_result(result)
        return future

    @staticmethod
    def shutdown(wait=True, cancel_futures=False):
        pass


def _new_file(dst_entry):
    """ The file a restore writes <dst_entry> into: (fd, path).

    Where nothing is at <dst_entry> yet, that is <dst_entry> itself.
    A temporary file and a rename were two changes of the directory for
    each file, and a directory takes them one at a time: with 43,000
    small files they were half of what the writers did. O_EXCL fails on
    anything that is there, a link too, so no link is followed.

    The price: a restore that is killed leaves the file it was writing
    half written under its name. A failed file and an interrupt remove
    it, as they remove a temporary file (_RestorePipeline._remove_tmp()).

    Where something is there, a temporary file next to it, renamed once
    it is whole: what was there stays until then. mkstemp, so two
    restores into the same directory cannot pick the same name.

    Both are made with 0600; the metadata pass sets the mode the entry
    is supposed to have.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    try:
        return os.open(dst_entry, flags, 0o600), dst_entry
    except FileExistsError:
        pass
    dst_dir = os.path.dirname(dst_entry) or "."
    return tempfile.mkstemp(dir=dst_dir, prefix=".otpme-restore-")


class _AnswersFirst:
    """ The connection of a restore while requests are sent ahead on it
    (_RestorePipeline._send()): a request other than those reads their
    answers first, the daemon answers in the order of the requests.
    OTPmeFS does the same with drain_writes(). """
    _PASS = ("send_retrieve_blocks", "recv_retrieve_blocks")

    def __init__(self, server, pipeline):
        self._server = server
        self._pipeline = pipeline

    def __getattr__(self, name):
        attr = getattr(self._server, name)
        if name in self._PASS or not callable(attr):
            return attr
        def call(*args, **kwargs):
            self._pipeline.receive_ahead()
            return attr(*args, **kwargs)
        return call


class _RestorePipeline:
    """ Restores files with the blocks of the next files on their way.

    Asking for one block, waiting, decrypting and checking it, writing
    it and only then asking for the next one kept the backup server
    waiting for the client most of the time (71% with py-spy, restore of
    /usr/bin, 2026-12-12). Now each block goes to a thread to be
    decrypted, decompressed and checked against its id, and the main
    thread asks for the next one. Over the end of a file too, as most
    files are one block. See RESTORE_WORKERS.

    The blocks are asked for several at a time, over the ends of files
    (retrieve_blocks()): a file of 14 KB waited 0.8 ms for its request,
    half of a restore of /usr/share/locale. A server from before that
    gets one request per block.

    The connection stays with the main thread: TLS from two threads
    breaks. A large file is written by a thread of its own, so the main
    thread does not stop fetching for it; a small one by the main thread,
    see RESTORE_WRITE_THREAD_SIZE. Either makes the file (_new_file()),
    writes its blocks in their order and closes it, as
    BackupClient._restore_file() does. Files are done in the order they
    came in.

    The errors of a file are not raised: a block that cannot be fetched,
    does not decrypt or is not the block it should be fails that file
    alone, the same as before. done() gives the finished files as
    (dst_entry, entry, written, error).
    """
    def __init__(self, client, workers=None, write_thread_size=None):
        self.client = client
        workers = workers or RESTORE_WORKERS
        self.pool = ThreadPoolExecutor(max_workers=workers,
                                    thread_name_prefix="restore")
        # One thread, so the writes of a file stay in order.
        self.writer = ThreadPoolExecutor(max_workers=1,
                                    thread_name_prefix="restore-write")
        self.in_main_thread = _InMainThread()
        if write_thread_size is None:
            write_thread_size = RESTORE_WRITE_THREAD_SIZE
        self.write_thread_size = write_thread_size
        # Files with blocks to fetch or to write, oldest first, by id().
        self.jobs = {}
        # Files with a block that is decrypted, or that failed or have
        # nothing to wait for: the ones _write_ready() looks at. Going
        # through all files each time was 22% of a restore of small
        # files. Filled by the decrypting threads too (append() of a
        # deque is thread safe).
        self.ready = collections.deque()
        # Files given to be finished, in that order.
        self.closing = collections.deque()
        # (job, hash) of blocks not asked for yet.
        self.wanted = collections.deque()
        self.wanted_bytes = 0
        # Blocks given to be written and not written yet, and the sizes
        # of those written since, appended by the writer thread too (see
        # _write_done(), append() of a deque is thread safe).
        self.writes_out = 0
        self.written = collections.deque()
        self.write_event = threading.Event()
        # Blocks asked for and not written yet, see RESTORE_WINDOW.
        self.in_flight = 0
        self.in_flight_bytes = 0
        self.finished = []
        # False once the server did not take retrieve_blocks.
        self.batch = True
        # Requests sent ahead, oldest first: (batch, size, pending). See
        # _send(). Only over a connection: a local BackupServer answers
        # at once.
        self.ahead = collections.deque()
        self.ahead_blocks = 0
        self.ahead_bytes = 0
        self.read_ahead = hasattr(client.server, "send_retrieve_blocks")
        # The connection is the one the restore asks for its entries
        # too: an answer sent ahead is read first, or the next request
        # gets it (TypeError in decrypt_rel_path(), 2026-12-12).
        self.server = client.server
        if self.read_ahead:
            client.server = _AnswersFirst(client.server, self)

    def add(self, dst_entry, entry):
        """ A file to restore. Its blocks are asked for when there are
        enough to ask for, or by finish(). """
        job = _RestoreJob(dst_entry, entry)
        if entry.get("size", 0) >= self.write_thread_size:
            job.writer = self.writer
        else:
            job.writer = self.in_main_thread
        self.jobs[id(job)] = job
        for h in entry["chunk_hashes"]:
            self.wanted.append((job, h))
            self.wanted_bytes += job.block_size
        if not job.to_fetch:
            # Empty: nothing to wait for.
            self.ready.append(job)
        self._fetch(final=False)
        self._write_ready()

    def done(self):
        """ The files finished since the last call. """
        finished = self.finished
        self.finished = []
        return finished

    def finish(self):
        """ Fetch and write what is left, wait for all files, then no
        more of them. """
        self._fetch(final=True)
        while self.in_flight:
            self._wait_oldest()
        # Nothing is on its way now: each file left is to be finished.
        self.ready.extend(self.jobs.values())
        self._write_ready()
        while self.closing:
            concurrent.futures.wait([self.closing[0].closing])
            self._write_ready()
        self.pool.shutdown(wait=True)
        self.writer.shutdown(wait=True)
        self.client.server = self.server
        return self.done()

    def receive_ahead(self):
        """ Read the answers to the requests sent ahead (_AnswersFirst). """
        while self.ahead:
            self._receive_oldest()

    def abort(self):
        """ Leave no temporary file behind (an exception that is not one
        of a file, an interrupt). """
        # The answers to requests sent ahead are read off the connection,
        # or the next request on it would get one of them.
        while self.ahead:
            batch, _size, pending = self.ahead.popleft()
            try:
                self.server.recv_retrieve_blocks([h for _job, h in batch], pending)
            except Exception:
                pass
        self.client.server = self.server
        self.pool.shutdown(wait=True, cancel_futures=True)
        self.writer.shutdown(wait=True, cancel_futures=True)
        for job in list(self.jobs.values()) + list(self.closing):
            job.pending.clear()
            if not job.replaced:
                self._remove_tmp(job)
        self.jobs.clear()
        self.closing.clear()
        self.wanted.clear()

    def _fetch(self, final):
        """ Ask for the blocks that are wanted, a batch at a time. Not
        final: only full batches. """
        while self.wanted:
            if not final \
            and len(self.wanted) < RETRIEVE_BLOCKS_MAX \
            and self.wanted_bytes < RETRIEVE_BLOCKS_BYTES:
                return
            batch = []
            size = 0
            # The server stops after RETRIEVE_BLOCKS_BYTES, counting what
            # it sends. With block_size, the average of a file, a file of
            # 4.5 blocks made a request of five and an answer of four, and
            # every answer that comes short stops the read ahead (_send()):
            # half the answers of a restore of /var/cache/apt. So what a
            # block can be at most: then the server sends all of them.
            max_size = 0
            while self.wanted and len(batch) < RETRIEVE_BLOCKS_MAX \
            and (not batch or max_size < RETRIEVE_BLOCKS_BYTES):
                job, h = self.wanted.popleft()
                self.wanted_bytes -= job.block_size
                if job.error is not None:
                    # Failed already: the rest of it is of no use.
                    job.to_fetch -= 1
                    self.ready.append(job)
                    continue
                batch.append((job, h))
                size += job.block_size
                max_size += job.block_max
            if not batch:
                continue
            while (self.in_flight or self.ahead) \
            and (self.in_flight + self.ahead_blocks + len(batch) > RESTORE_WINDOW
                or self.in_flight_bytes + self.ahead_bytes + size > RESTORE_WINDOW_BYTES):
                if self.in_flight:
                    self._wait_oldest()
                else:
                    self._receive_oldest()
            self._send(batch, size)
        if final:
            while self.ahead:
                self._receive_oldest()

    def _send(self, batch, size):
        """ Ask for the blocks of <batch>.

        Over a connection the request goes out before the answer to the
        one before it is read, as OTPmeFS does with a file read in a
        row: one request at a time left the link empty for 3 s of a
        restore of 1.2 GB that took 14.5 s -- the request sent, the
        server reading the blocks, the answer handed on. The answer
        itself came at 106 MiB/s (2026-12-12). So one request is always
        on its way while the main thread works on the answer to the one
        before. """
        hashes = [h for _job, h in batch]
        if self.batch and self.read_ahead:
            try:
                pending = self.client.server.send_retrieve_blocks(hashes)
            except Exception as e:
                self.client.logger.debug("Cannot send retrieve_blocks ahead: %s", e)
                self.read_ahead = False
            else:
                self.ahead.append((batch, size, pending))
                self.ahead_blocks += len(batch)
                self.ahead_bytes += size
                if len(self.ahead) >= RETRIEVE_AHEAD:
                    self._receive_oldest()
                return
        # Nothing may be on its way when a request waits for its answer.
        while self.ahead:
            self._receive_oldest()
        self._complete(batch, self._retrieve(hashes))

    def _receive_oldest(self):
        """ The answer to the oldest request sent ahead. """
        batch, size, pending = self.ahead.popleft()
        self.ahead_blocks -= len(batch)
        self.ahead_bytes -= size
        results = self._recv(batch, pending)
        if not isinstance(results, Exception) and len(results) == len(batch):
            self._take(batch, results)
            return
        # Fewer blocks than asked for, or none: the rest of them has to
        # come before the blocks asked for after them, a file is written
        # in the order of its blocks. So the answers to those are read
        # first, the rest is asked for and then they are taken.
        later = []
        while self.ahead:
            later_batch, later_size, later_pending = self.ahead.popleft()
            self.ahead_blocks -= len(later_batch)
            self.ahead_bytes -= later_size
            later.append((later_batch, self._recv(later_batch, later_pending)))
        self._complete(batch, results)
        for later_batch, later_results in later:
            self._complete(later_batch, later_results)

    def _recv(self, batch, pending):
        """ The blocks of an answer to a request sent ahead, or the
        exception it failed with. """
        try:
            return self.client.server.recv_retrieve_blocks([h for _job, h in batch], pending)
        except Exception as e:
            return e

    def _complete(self, batch, results):
        """ Take the blocks of <batch>, the ones <results> does not have
        asked for again: the server stops after RETRIEVE_BLOCKS_BYTES.
        Nothing is on its way here. """
        if isinstance(results, Exception):
            # As in _retrieve().
            self.client.logger.debug("No retrieve_blocks, one block per request: %s", results)
            self.batch = False
            results = []
        results = list(results)
        while len(results) < len(batch):
            results.extend(self._retrieve([h for _job, h in batch[len(results):]]))
        self._take(batch, results)

    def _take(self, batch, results):
        """ Hand the blocks of <batch> to the threads that decrypt them,
        in their order. """
        for (job, h), (blob, error) in zip(batch, results):
            job.to_fetch -= 1
            if job.error is not None:
                # Failed, maybe in the writer: to be finished.
                self.ready.append(job)
                continue
            if error is not None:
                if not isinstance(error, Exception):
                    error = OTPmeException(error)
                job.error = error
                self.ready.append(job)
                continue
            future = self.pool.submit(self.client.open_block, h, blob)
            future.add_done_callback(lambda _future, job=job: self.ready.append(job))
            job.pending.append(future)
            self.in_flight += 1
            self.in_flight_bytes += job.block_size
        self._write_ready()

    def _retrieve(self, hashes):
        """ (blob, None) or (None, error) of the first ones of <hashes>. """
        if self.batch:
            try:
                return self.client.server.retrieve_blocks(hashes)
            except Exception as e:
                # A server from before retrieve_blocks(): one by one from
                # here on. Another error the same: a connection that is
                # gone fails each block, and that each file.
                self.client.logger.debug("No retrieve_blocks, one block per request: %s", e)
                self.batch = False
        result = []
        for h in hashes:
            try:
                result.append((self.client.server.retrieve_block(h), None))
            except Exception as e:
                result.append((None, e))
        return result

    def _wait_oldest(self):
        """ Wait for a block to be written, or the oldest one on its way
        to be decrypted, then write. """
        if self.writes_out:
            # Cleared before the look, so a write that ends in between
            # sets it again.
            self.write_event.clear()
            if not self.written:
                self.write_event.wait()
        else:
            for job in self.jobs.values():
                if job.pending:
                    concurrent.futures.wait([job.pending[0]])
                    break
        self._write_ready()

    def _write_done(self, size):
        """ A writer is through with a block (any thread). """
        self.written.append(size)
        self.write_event.set()

    def _write_ready(self):
        """ Write the blocks that are decrypted, or give them to the
        writer thread, in the order of each file, and finish the files
        that are whole or failed. """
        # The writes that are through, in any order: the main thread does
        # not wait for the writer thread.
        while self.written:
            size = self.written.popleft()
            self.writes_out -= 1
            self.in_flight -= 1
            self.in_flight_bytes -= size
        while self.ready:
            job = self.ready.popleft()
            if job.closing is not None:
                # Finished already (it is in there once per block).
                continue
            while job.error is None and job.pending and job.pending[0].done():
                future = job.pending.popleft()
                try:
                    data = future.result()
                except Exception as e:
                    job.error = e
                    self.in_flight -= 1
                    self.in_flight_bytes -= job.block_size
                    break
                # The last block closes the file, in the same go: one
                # task for a file of one block.
                last = not job.pending and not job.to_fetch
                write = job.writer.submit(self._put, job, data, last)
                self.writes_out += 1
                write.add_done_callback(lambda _future, size=job.block_size: self._write_done(size))
                if last:
                    job.closing = write
            if job.closing is None:
                if job.error is not None:
                    # The blocks still on their way are of no use.
                    self.in_flight -= len(job.pending)
                    self.in_flight_bytes -= len(job.pending) * job.block_size
                    job.pending.clear()
                    job.closing = job.writer.submit(self._close, job)
                elif not job.to_fetch and not job.pending:
                    # Empty.
                    job.closing = job.writer.submit(self._close, job)
                else:
                    continue
            del self.jobs[id(job)]
            self.closing.append(job)
        while self.closing and self.closing[0].closing.done():
            job = self.closing.popleft()
            if job.error is not None:
                self.finished.append((job.dst_entry, job.entry, None, job.error))
                continue
            self.finished.append((job.dst_entry, job.entry, job.written, None))

    # The writer thread, or the main thread for a small file.

    @staticmethod
    def _create(job):
        try:
            fd, job.tmp_path = _new_file(job.dst_entry)
            job.fh = os.fdopen(fd, "wb")
        except Exception as e:
            job.error = e

    @classmethod
    def _put(cls, job, data, last):
        """ A block of the file, made with the first one, closed with
        the last one. """
        if job.error is None:
            if job.fh is None:
                cls._create(job)
            if job.error is None:
                try:
                    job.fh.write(data)
                    job.written += len(data)
                except Exception as e:
                    job.error = e
        if last:
            cls._close(job)

    @classmethod
    def _close(cls, job):
        if job.error is None and job.fh is None:
            # Empty.
            cls._create(job)
        if job.error is None:
            try:
                job.fh.close()
                job.fh = None
                if job.tmp_path != job.dst_entry:
                    os.replace(job.tmp_path, job.dst_entry)
                job.replaced = True
            except Exception as e:
                job.error = e
        if job.error is not None:
            cls._remove_tmp(job)

    @staticmethod
    def _remove_tmp(job):
        if job.fh is not None:
            try:
                job.fh.close()
            except OSError:
                pass
            job.fh = None
        if job.tmp_path is not None:
            try:
                os.unlink(job.tmp_path)
            except OSError:
                pass


class _PendingBlock:
    """ A block read by a backup and not sent yet. Its ID and the blob to
    store are made by the threads of _BackupSender. """
    __slots__ = ("h", "hashing", "data", "exists", "blob")

    def __init__(self, hashing, data):
        self.h = None
        # The future of its ID, until hash() has it.
        self.hashing = hashing
        self.data = data
        # The answer to blocks_exist.
        self.exists = None
        # The future of the blob, if it is to be stored.
        self.blob = None

    def hash(self):
        """ The ID of the block. """
        if self.h is None:
            self.h = self.hashing.result()
            self.hashing = None
        return self.h


def _not_the_file(method):
    """ An OSError out of _BackupSender is not one of the file being read:
    a block encrypted in a thread or sent ahead may be one of a file
    before it. The backup loop skips a file on an OSError and goes on;
    this fails the backup instead, rather than a snapshot with a block
    missing. """
    def wrapper(self, *args, **kwargs):
        try:
            return method(self, *args, **kwargs)
        except OSError as e:
            raise OTPmeException(str(e)) from e
    wrapper.__name__ = method.__name__
    wrapper.__doc__ = method.__doc__
    return wrapper


class _BackupServerProxy:
    """ The server of a backup while requests are sent ahead
    (_BackupSender): write_entry() takes its place behind the blocks
    before it, any other request waits until everything sent ahead is
    answered, the daemon answers in the order of the requests. """
    def __init__(self, server, sender):
        self._server = server
        self._sender = sender

    def write_entry(self, snap_name, path, metadata):
        return self._sender.write_entry(snap_name, path, metadata)

    def __getattr__(self, name):
        attr = getattr(self._server, name)
        if not callable(attr):
            return attr
        def call(*args, **kwargs):
            self._sender.flush()
            return attr(*args, **kwargs)
        return call


class _BackupSender:
    """ Sends the blocks and entries of a backup without waiting for each
    answer.

    Asking for each block whether it is there, storing it and writing the
    entry of its file each waited for the answer: three times 0.5 ms for
    each small file, 55% of a backup of 43,000 files of
    /usr/share/locale, with the backup server waiting for the next
    request 87% of the time (py-spy, 2026-12-13). With large files the
    link was empty while the next block was read and encrypted.

    Now the blocks are asked for several at a time (blocks_exist()), and
    the request goes out before the answer to the one before it is read,
    as a restore does (_RestorePipeline). The blocks that are not there
    are stored and the entries written in the order they came, several
    in one request (store_items()), sent ahead; their answers are read
    when there is too much on its way or before any other request. An
    error in one of them fails the backup, as it did before, a few
    requests later.

    A server from before blocks_exist() and store_items() fails the
    backup: it answers "Unknown command". A local BackupServer answers at
    once: it is called as before.

    The ID of a block is made in a thread (BACKUP_HASH_WORKERS) while the
    next one is read, the blob of a block to store in another
    (BACKUP_WORKERS) when the answer says it is not there; they go out in
    their order all the same. The entry of a file takes the IDs of its
    blocks when it is sent (write_file_entry()): the backup goes on with
    the next file and does not wait for them. With all of it in one thread a backup got
    65 MiB/s of 111 out of the link with large files and 13 MiB/s with
    small ones, the client busy all the time (otpme-host1, 2026-12-13).
    """
    def __init__(self, client):
        self.client = client
        self.server = client.server
        self.ahead = hasattr(self.server, "send_store_items")
        self.pool = ThreadPoolExecutor(max_workers=BACKUP_WORKERS,
                                    thread_name_prefix="backup")
        self.hasher = ThreadPoolExecutor(max_workers=BACKUP_HASH_WORKERS,
                                    thread_name_prefix="backup_hash")
        # Data of the blocks given to the threads to encrypt and not sent
        # yet.
        self.encrypting_bytes = 0
        # Blocks and entries not sent yet, in their order: _PendingBlock
        # or (snap_name, path, metadata, blocks of a file or None).
        self.items = collections.deque()
        # The next store_items request: its snapshot, its items, the
        # blobs of its blocks.
        self.store_snap = None
        self.store_items = []
        self.store_blobs = []
        self.store_bytes = 0
        # Blocks not asked for yet.
        self.unasked = []
        self.unasked_bytes = 0
        # Requests sent and not answered: (kind, pending, size, blocks).
        self.sent = collections.deque()
        self.sent_bytes = 0
        self.asked = 0
        self.recent = collections.OrderedDict()
        self.dedup_blocks = 0
        self.new_blocks = 0
        self.stored_bytes = 0
        if self.ahead:
            client.server = _BackupServerProxy(self.server, self)

    def close(self):
        """ The server as it was, and no more threads. """
        self.client.server = self.server
        self.pool.shutdown(wait=True, cancel_futures=True)
        self.hasher.shutdown(wait=True, cancel_futures=True)

    @_not_the_file
    def add_block(self, data):
        """ A block of a file, stored if the server does not have it.
        hash() of what it returns is its ID. """
        if not self.ahead or len(data) < BACKUP_HASH_INLINE:
            block = _PendingBlock(None, data)
            block.h = self.client.hash_block(data)
        else:
            block = _PendingBlock(self.hasher.submit(self.client.hash_block, data), data)
        if not self.ahead:
            h = block.hash()
            if self.server.block_exists(h):
                self.dedup_blocks += 1
            else:
                self.server.store_block(h, self.client.encrypt_block(data))
                self.stored_bytes += len(data)
                self.new_blocks += 1
            block.data = None
            return block
        self.items.append(block)
        self.unasked.append(block)
        self.unasked_bytes += len(data)
        if len(self.unasked) >= BLOCKS_EXIST_MAX \
        or self.unasked_bytes >= BLOCKS_EXIST_BYTES:
            self._ask()
        return block

    @_not_the_file
    def write_entry(self, snap_name, path, metadata):
        """ The entry of a path, after the blocks before it. """
        if not self.ahead:
            return self.server.write_entry(snap_name, path, metadata)
        self.items.append((snap_name, path, metadata, None))
        self._send_ready()
        return True

    @_not_the_file
    def write_file_entry(self, snap_name, path, metadata, blocks):
        """ The entry of a file, after its <blocks> (add_block()). Its
        "chunk_hashes" are the IDs of <blocks>, set when it is sent. """
        if not self.ahead:
            metadata["chunk_hashes"] = [block.hash() for block in blocks]
            return self.server.write_entry(snap_name, path, metadata)
        self.items.append((snap_name, path, metadata, blocks))
        self._send_ready()
        return True

    @_not_the_file
    def flush(self):
        """ Send all, and read all answers. """
        if not self.ahead:
            return
        self._ask()
        while self.asked:
            self._recv_one()
            self._send_ready()
        self._send_ready(wait=True)
        self._send_items()
        while self.sent:
            self._recv_one()

    def abort(self):
        """ Read what is answered still, so that the connection can take
        the next request (unlock_repo()). """
        self.items.clear()
        self.unasked = []
        self.store_items = []
        self.store_blobs = []
        while self.sent:
            _kind, pending, _size, _blocks = self.sent.popleft()
            try:
                self.server.recv_ahead(pending)
            except Exception:
                pass
        self.asked = 0

    def _ask(self):
        """ Ask whether the blocks not asked for yet are there. """
        if not self.unasked:
            return
        blocks = self.unasked
        self.unasked = []
        self.unasked_bytes = 0
        pending = self.server.send_blocks_exist([block.hash() for block in blocks])
        self.sent.append(("exists", pending, 0, blocks))
        self.asked += 1
        while self.asked >= BLOCKS_EXIST_AHEAD:
            self._recv_one()
        self._send_ready()

    def _answered(self, blocks, answers):
        """ Whether <blocks> are there, in their order. The ones to store
        go to the threads to be compressed and encrypted. The same block
        as one sent already is stored once. """
        for block, exists in zip(blocks, answers):
            block.exists = bool(exists)
            if block.exists or block.h in self.recent:
                continue
            self.recent[block.h] = True
            if len(self.recent) > BACKUP_RECENT_BLOCKS:
                self.recent.popitem(last=False)
            block.blob = self.pool.submit(self.client.encrypt_block, block.data)
            self.encrypting_bytes += len(block.data)

    def _recv_one(self):
        """ The answer to the oldest request sent. """
        kind, pending, size, blocks = self.sent.popleft()
        self.sent_bytes -= size
        status, response = self.server.recv_ahead(pending)
        if kind != "exists":
            if status is False:
                raise OTPmeException(response)
            return
        self.asked -= 1
        if status is False:
            # A server from before blocks_exist() as well.
            raise OTPmeException(response)
        if not isinstance(response, list) or len(response) != len(blocks):
            count = len(response) if isinstance(response, list) else None
            msg = _("Invalid response to blocks_exist: {count} answers for {asked}")
            msg = msg.format(count=count, asked=len(blocks))
            raise OTPmeException(msg)
        self._answered(blocks, response)

    def _send_ready(self, wait=False):
        """ Store the blocks that are not there and write the entries, in
        their order, up to the first block without an answer, or the first
        one still encrypted unless we <wait> or the threads have too much
        already. """
        while self.items:
            item = self.items[0]
            if isinstance(item, _PendingBlock):
                if item.exists is None:
                    return
                if item.blob is None:
                    self.items.popleft()
                    self.dedup_blocks += 1
                    item.data = None
                    continue
                if not item.blob.done() and not wait \
                and self.encrypting_bytes <= BACKUP_ENCRYPT_BYTES:
                    return
                self.items.popleft()
                blob = item.blob.result()
                self.encrypting_bytes -= len(item.data)
                self.store_items.append(["block", item.h, len(blob)])
                self.store_blobs.append(blob)
                self.store_bytes += len(blob)
                self.stored_bytes += len(item.data)
                self.new_blocks += 1
                item.data = None
                item.blob = None
            else:
                self.items.popleft()
                snap_name, path, metadata, blocks = item
                if blocks is not None:
                    # Asked for before, so all made already.
                    metadata["chunk_hashes"] = [block.hash() for block in blocks]
                if self.store_items and snap_name != self.store_snap:
                    self._send_items()
                self.store_snap = snap_name
                self.store_items.append(["entry", path, metadata])
            if len(self.store_items) >= STORE_ITEMS_MAX \
            or self.store_bytes >= STORE_ITEMS_BYTES:
                self._send_items()

    def _send_items(self):
        """ Send the blocks and entries gathered, in one request. """
        if not self.store_items:
            return
        if len(self.store_blobs) == 1:
            # A large block alone: not copied once more.
            data = self.store_blobs[0]
        else:
            data = b"".join(self.store_blobs)
        pending = self.server.send_store_items(self.store_snap,
                                            self.store_items, data)
        self.sent.append(("items", pending, self.store_bytes, None))
        self.sent_bytes += self.store_bytes
        self.store_items = []
        self.store_blobs = []
        self.store_bytes = 0
        while self.sent_bytes > BACKUP_AHEAD_BYTES \
        or len(self.sent) > BACKUP_AHEAD_MAX:
            self._recv_one()


# ---------------------------------------------------------------------------
# BackupClient — crypto + file I/O
# ---------------------------------------------------------------------------

class BackupClient:
    """Handles encryption/decryption and filesystem operations.

    Everything the repository holds goes through the server interface, and
    everything that needs the key happens here: the server sees no plaintext,
    no path and no chunk ID it could have computed itself.  The one thing the
    client does read directly is the ctime of each path of the previous
    snapshot, to find out what changed, see _open_prev_index().
    """

    _CACHE_BASE = "/var/cache/otpme/backup"

    def __init__(self, server: object = None, password: str = None,
                 key: bytes = None, salt: bytes = None,
                 compress: bool = True):
        self.server = server
        self.compress = compress
        if key is not None:
            if len(key) != KEY_SIZE:
                raise ValueError(f"Key must be {KEY_SIZE} bytes, got {len(key)}")
            self.key = key
        elif password is not None:
            if salt is None:
                if server is None:
                    raise ValueError("Either server or salt must be provided")
                salt = server.get_salt()
            self.key = derive_key(password, salt)
        # Derive AES-SIV key for path encryption
        if hasattr(self, 'key'):
            self._path_key = _derive_path_key(self.key)
            self._siv = AESSIV(self._path_key)
            self._path_cache = _PathCache(self._siv)
            self._id_key = _derive_id_key(self.key)
        else:
            self._siv = None
            self._path_cache = None
            self._id_key = None
        self.logger = config.logger

    def encrypt_rel_path(self, rel_path: str) -> str:
        """Encrypt a relative path for storage on the server."""
        if self._siv is None or not rel_path or rel_path == '.':
            return rel_path
        return self._path_cache.encrypt(rel_path)

    def decrypt_rel_path(self, enc_path: str) -> str:
        """Decrypt an encrypted relative path from the server."""
        if self._siv is None or not enc_path or enc_path == '.':
            return enc_path
        return self._path_cache.decrypt(enc_path)

    def encrypt_symlink_target(self, target: str) -> str:
        """Encrypt a symlink target path using AES-SIV.

        Preserves leading '/' for absolute symlinks.
        """
        if self._siv is None or not target:
            return target
        absolute = target.startswith('/')
        enc = encrypt_path(self._siv, target.lstrip('/'))
        return ('/' + enc) if absolute else enc

    def decrypt_symlink_target(self, enc_target: str) -> str:
        """Decrypt an encrypted symlink target path.

        Falls back to returning the value as-is for legacy unencrypted targets.
        """
        if self._siv is None or not enc_target:
            return enc_target
        absolute = enc_target.startswith('/')
        try:
            dec = decrypt_path(self._siv, enc_target.lstrip('/'))
        except Exception:
            return enc_target
        return ('/' + dec) if absolute else dec

    def hash_block(self, plaintext: bytes) -> str:
        """Return the chunk ID of a plaintext block.

        Keyed, not a plain hash of the plaintext. The ID is the one thing
        about a chunk that the repository stores in the clear -- in the index,
        the chunks file, the pack index and the pack record header. A plain
        SHA-256 would let anybody with read access to the repository answer
        "is this particular file in this backup?": chunk the file the same
        way, hash it, look the ID up. With the repository key in the MAC that
        question can no longer be asked from outside.

        Deduplication is unaffected: it only ever worked within one
        repository, and a repository has one key.
        """
        return block_id(self._id_key, plaintext)

    def encrypt_block(self, plaintext: bytes) -> bytes:
        """Compress (if enabled) and encrypt a plaintext block.  Returns flag+ciphertext.

        Data that is compressed already (packages, images, archives) is
        not tried whole: zlib takes longer on what it cannot make smaller,
        40 MiB/s on blocks of .deb files at level 1 and 6 alike, and that
        was 58% of a backup of 1.6 GiB of them that saved nothing (20
        MiB/s, otpme-host1, 2026-12-13). The start of the block is tried
        first, COMPRESS_PROBE_SIZE of it. The price: a block whose start
        does not compress and the rest would is stored as it is.
        """
        if self.compress:
            if len(plaintext) > 2 * COMPRESS_PROBE_SIZE:
                probe = plaintext[:COMPRESS_PROBE_SIZE]
                probe_size = len(zlib.compress(probe, COMPRESS_LEVEL))
                if probe_size >= COMPRESS_PROBE_RATIO * len(probe):
                    return FLAG_RAW + encrypt_block(self.key, plaintext)
            compressed = zlib.compress(plaintext, COMPRESS_LEVEL)
            if len(compressed) < len(plaintext):
                return FLAG_ZLIB + encrypt_block(self.key, compressed)
        return FLAG_RAW + encrypt_block(self.key, plaintext)

    _KEY_CHECK_MAGIC = b"otpme-backup-key-check-v1"

    def _key_check_plaintext(self) -> bytes:
        """What the key check blob has to decrypt to.

        The salt is part of it, so the blob belongs to this repository and
        not merely to this key.
        """
        return self._KEY_CHECK_MAGIC + b"\n" + self.server.get_salt()

    def verify_key(self, dry_run: bool=False) -> None:
        """Make sure we hold the key this repository was written with.

        A wrong key does not fail on its own: every path is encrypted with
        it, so the whole tree looks new, nothing dedups, and the snapshots
        already there can no longer be read -- the repository would end up
        holding two sets of data nobody can use together.  So the repository
        keeps a blob encrypted with its key.  AES-GCM authenticates, which
        makes decrypting it at all the proof; we compare the plaintext too,
        to also catch a blob carried over from another repository.

        A repository that has none yet gets one, which is the case for a
        fresh one.  Raises OTPmeException on a mismatch.

        <dry_run> writes nothing: a repository without a key check gets
        none. And a repository that is not there yet, before the first
        backup, has nothing to check: the server takes no command but
        the ones that make it ("Open repository first."). A dry run with
        the wrong key on a repository that is there is refused as any
        other run.
        """
        if dry_run:
            try:
                blob = self.server.get_key_check()
            except Exception:
                return
            if not blob:
                return
        else:
            blob = self.server.get_key_check()
        # After the key check: it asks the server for the salt, which a
        # repository that is not there yet refuses as well.
        wanted = self._key_check_plaintext()
        if not blob:
            self.server.set_key_check(self.encrypt_block(wanted))
            return
        try:
            got = self.decrypt_block(blob)
        except Exception as e:
            msg = _("Wrong backup key for this repository.")
            raise OTPmeException(msg) from e
        if got != wanted:
            msg = _("Wrong backup key for this repository.")
            raise OTPmeException(msg)

    def decrypt_block(self, blob: bytes) -> bytes:
        """Decrypt and decompress an encrypted blob from the server."""
        flag, encrypted = blob[:1], blob[1:]
        data = decrypt_block(self.key, encrypted)
        if flag == FLAG_ZLIB:
            data = zlib.decompress(data)
        return data

    def _snap_index_cache_dir(self) -> str:
        """Return per-repo cache directory for the snap-index.

        Uses the salt as a stable repo identifier (unique per repo).
        Only one cached copy is kept (overwritten on each download).
        """
        salt = self.server.get_salt()
        repo_hash = hashlib.sha256(salt).hexdigest()[:16]
        cache_dir = os.path.join(self._CACHE_BASE, repo_hash)
        # Ensure .nobackup marker exists so the cache is excluded from backups
        nobackup = os.path.join(self._CACHE_BASE, ".nobackup")
        if not os.path.exists(nobackup):
            os.makedirs(self._CACHE_BASE, exist_ok=True)
            open(nobackup, 'a').close()
        return cache_dir

    def _open_prev_index(self, prev_snap: str) -> None:
        """Open access to the previous snapshot's index for lookups.

        For local servers: uses the server's snap-index SQLite directly.
        For remote servers: the ctime of each path of the snapshot, see
        _load_prev_ctimes(). A server from before that: downloads the
        compressed snap-index DB to the local cache.
        """
        self._prev_snap = None
        self._prev_db = None
        self._prev_ctimes = None
        if hasattr(self, '_prev_snap_id_cached'):
            del self._prev_snap_id_cached
        if prev_snap is None:
            return
        if isinstance(self.server, BackupServer):
            # Local: use server's snap-index directly
            self._prev_snap = prev_snap
            return
        if self._load_prev_ctimes(prev_snap):
            self._prev_snap = prev_snap
            return
        # Remote: download compressed snap-index DB to cache
        idx_info = self.server.get_snap_index_info(prev_snap)
        total = idx_info['size']
        fingerprint = idx_info['fingerprint']
        if total == 0:
            return
        cache_dir = self._snap_index_cache_dir()
        os.makedirs(cache_dir, exist_ok=True)
        cached_db = os.path.join(cache_dir, "snap_index.db")
        fp_file = os.path.join(cache_dir, "fingerprint")
        # Check if cached copy is still current
        cached_fp = ''
        if os.path.exists(fp_file) and os.path.exists(cached_db):
            cached_fp = open(fp_file).read().strip()
        if cached_fp == fingerprint and os.path.getsize(cached_db) > 0:
            self.logger.info("Snap index cache is current, skipping download")
        else:
            chunk_size = 64 * 1024 * 1024  # 64 MiB
            offset = 0
            transferred = 0
            with open(cached_db, 'wb') as f:
                while offset < total:
                    compressed = self.server.get_snap_index_chunk(
                        prev_snap, offset, chunk_size)
                    if not compressed:
                        break
                    chunk = zlib.decompress(compressed)
                    f.write(chunk)
                    transferred += len(compressed)
                    offset += len(chunk)
            # Save fingerprint for next time
            with open(fp_file, 'w') as f:
                f.write(fingerprint + '\n')
            self.logger.info("Snap index downloaded (%d bytes, %d compressed)",
                        total, transferred)
        self._prev_db = sqlite3.connect(cached_db)
        self._prev_snap = prev_snap

    def _load_prev_ctimes(self, prev_snap: str) -> bool:
        """ Get the ctime of each path of the snapshot before from the
        server, into a table of our own. False if the server cannot.

        That is all a backup needs of it, see _prev_ctime(). The whole
        snap-index was downloaded for it before, every snapshot of the
        repository: 4.7 GB for 500,000 paths (measured 2026-12-12), and
        again after each backup, which changed it. Written at the speed
        of the disk of the host, that was minutes of each backup. These
        are 24 bytes per path, and fetched anew each time: nothing to
        keep up to date.

        A table on disk and not a dict: a repository of 14.5 million
        files would want gigabytes of memory for it.
        """
        try:
            self.server.open_ctime_cursor(prev_snap)
        except Exception as e:
            # A server from before next_ctimes().
            self.logger.info("Server sends no ctimes, downloading the snap index: %s", e)
            return False
        cache_dir = self._snap_index_cache_dir()
        os.makedirs(cache_dir, exist_ok=True)
        db_path = os.path.join(cache_dir, "prev_ctimes.db")
        for x in (db_path, f"{db_path}-journal"):
            try:
                os.remove(x)
            except FileNotFoundError:
                pass
        db = sqlite3.connect(db_path)
        try:
            # Made anew on each backup: nothing in it is worth a journal.
            db.execute("PRAGMA journal_mode=OFF")
            db.execute("PRAGMA synchronous=OFF")
            # The digests come in no order: with the 2 MB page cache
            # SQLite has by default, 14.5 million of them took 126 s to
            # put in, with 256 MB 47 s (2026-12-12). Given back below,
            # the lookups during the backup are as fast without it.
            db.execute("PRAGMA cache_size=-262144")
            db.execute("""CREATE TABLE ctimes (
                digest BLOB PRIMARY KEY,
                ctime REAL NOT NULL) WITHOUT ROWID""")
            count = 0
            while True:
                data = self.server.next_ctimes(50000)
                if not data:
                    break
                if len(data) % _CTIME_RECORD.size:
                    msg = _("Invalid ctimes from server: {size} bytes")
                    msg = msg.format(size=len(data))
                    raise OTPmeException(msg)
                db.executemany("INSERT OR REPLACE INTO ctimes VALUES (?, ?)",
                                _CTIME_RECORD.iter_unpack(data))
                count += len(data) // _CTIME_RECORD.size
            db.commit()
            db.execute("PRAGMA cache_size=-2000")
        except Exception:
            db.close()
            raise
        self._prev_ctimes = db
        self.logger.info("Got the ctimes of %d paths of snapshot %s",
                        count, prev_snap)
        # What the download left, of no use with this server.
        for x in ("snap_index.db", "fingerprint"):
            try:
                os.remove(os.path.join(cache_dir, x))
            except FileNotFoundError:
                pass
        return True

    def _prev_ctime(self, rel_path: str):
        """ The ctime of a path in the previous snapshot, None if it is
        not there. """
        if getattr(self, "_prev_snap", None) is None:
            return None
        if getattr(self, "_prev_ctimes", None) is not None:
            row = self._prev_ctimes.execute(
                        "SELECT ctime FROM ctimes WHERE digest = ?",
                        (_path_digest(rel_path),)).fetchone()
            if row is None:
                return None
            return row[0]
        val = self._prev_index_get(rel_path)
        if val is None:
            return None
        try:
            return _entry_ctime(val)
        except (struct.error, IndexError):
            return None

    def _prev_index_get(self, rel_path: str) -> bytes:
        """Look up a path in the previous snapshot's index. Returns entry_data or None."""
        if self._prev_snap is None:
            return None
        if isinstance(self.server, BackupServer):
            # Local: direct lookup via server's snap-index
            return self.server._snap_index_get(self._prev_snap, rel_path)
        # Remote: lookup in the downloaded copy. It carries the snap_entries
        # table, so this is the same indexed query the server would run.
        if self._prev_db is None:
            return None
        snap_id = self._resolve_prev_snap_id()
        if snap_id == 0:
            return None
        row = self._prev_db.execute(BackupServer._SNAP_GET_SQL,
                                    (rel_path, snap_id)).fetchone()
        if row is None:
            return None
        return row[0]

    def _resolve_prev_snap_id(self) -> int:
        """Get snap_id for prev_snap from the local SQLite copy (remote case)."""
        if hasattr(self, '_prev_snap_id_cached'):
            return self._prev_snap_id_cached
        if self._prev_db is None:
            return 0
        row = self._prev_db.execute("SELECT snap_id FROM snap_meta WHERE snap_name=?",
                                     (self._prev_snap,)).fetchone()
        if row is None:
            return 0
        self._prev_snap_id_cached = row[0]
        return row[0]

    def _close_prev_index(self) -> None:
        """Close prev-index access. Cache is kept for next run."""
        # A dry run never opened it (_open_prev_index() makes _prev_db).
        if getattr(self, "_prev_db", None) is not None:
            self._prev_db.close()
            self._prev_db = None
        if getattr(self, "_prev_ctimes", None) is not None:
            self._prev_ctimes.close()
            self._prev_ctimes = None
        self._prev_snap = None
        if hasattr(self, '_prev_snap_id_cached'):
            del self._prev_snap_id_cached

    def backup(self, source: str, name: Optional[str] = None,
               special_files: bool = False,
               excludes: Optional[list] = None,
               includes: Optional[list] = None,
               dry_run: bool = False) -> str:
        """Walk source directory, encrypt blocks, store via server.

        excludes: list of fnmatch patterns matched against the relative path.
        includes: list of fnmatch patterns that override excludes.
        dry_run:  if True, only log what would be backed up without storing anything.

        Refuses to run with the wrong key for the repository, see
        verify_key().
        """
        source = os.path.realpath(source)
        if not os.path.isdir(source):
            raise ValueError(f"Not a directory: {source}")

        snap_name = name or datetime.now().strftime("%Y-%m-%dT%H-%M-%S")

        if not dry_run:
            self.server.lock_repo()
        sender = None
        try:
            # Before anything is written: a wrong key would not fail on its
            # own, it would quietly fill the repository with data that does
            # not go with what is already there. A dry run writes nothing
            # and checks only where there is something to check, see
            # verify_key(). It skipped the check altogether before, and a
            # dry run with the wrong key listed as if all was well.
            self.verify_key(dry_run=dry_run)
            if not dry_run:
                sender = _BackupSender(self)
            return self._backup_locked(source, snap_name, special_files,
                                        excludes, includes, dry_run, sender)
        except BaseException:
            if sender is not None:
                sender.abort()
            raise
        finally:
            if sender is not None:
                sender.close()
            if not dry_run:
                self.server.unlock_repo()

    def _backup_locked(self, source, snap_name, special_files, excludes,
                        includes, dry_run, sender=None):
        if not dry_run:
            # Determine previous complete snapshot for change detection
            prev_snap = None
            snaps = self.server.list_snapshots()
            for s in reversed(snaps):
                if s["complete"]:
                    prev_snap = s["name"]
                    break

            # Fetch previous index for O(1) lookups
            self._open_prev_index(prev_snap)

            self.server.create_snapshot(snap_name)
            self.server.set_running(snap_name)
            repo_mode = self.server.get_mode()
        else:
            # A dry run only lists what it would back up and asks the
            # server nothing: before the first backup there is no
            # repository yet, and the server takes no command but the
            # ones that make it ("Open repository first.").
            repo_mode = None

        total_bytes = 0
        # What this backup read from the source: the throughput. Unlike
        # total_bytes not the files that were unchanged.
        bytes_read = 0
        file_count = 0
        skipped_files = 0
        unchanged_entries = []  # (rel_path, is_dir) for batch link
        _unchanged_flush_size = 10000
        # (path, reason) of what could not be backed up: a directory or
        # file that cannot be read, an I/O error. The snapshot is still
        # finished -- it has all the rest, and an incomplete one is no
        # previous snapshot for the next backup (which then reads
        # everything again) and is left alone by the retention. But the
        # backup says so, and backupd reports it as failed.
        not_backed_up = []
        # Files that changed while they were read: in the snapshot as
        # they were read, a warning and no failed backup.
        changed_files = []

        def read_meta(read, fpath, what):
            """ An ACL or the extended attributes of an entry. One that
            cannot be read is left out, the entry is backed up all the
            same, and it is counted as not backed up: a restore would
            not give it back as it was. """
            try:
                return read(fpath)
            except OSError as exc:
                reason = f"{what} not backed up: {exc.strerror or exc}"
                self.logger.warning("%s: %s", fpath, reason)
                not_backed_up.append((fpath, reason))
                return None

        def store_meta(enc_rel, meta, fpath):
            """ Owner, mode and ACL on the tree/ entry of the server
            (tree mode). What it could not set is not in the backup. """
            problems = self.server.set_entry_metadata(snap_name, enc_rel, meta)
            if not problems:
                return
            reason = f"Metadata not stored: {'; '.join(problems)}"
            self.logger.warning("%s: %s", fpath, reason)
            not_backed_up.append((fpath, reason))

        # One pass over the tree creates the entries and stores the blocks,
        # applying the metadata of everything but a directory right away.
        # Directories come last, deepest-first, so that writing below them
        # does not clobber the mtime we just set.

        dir_entries = []  # (rel_path, meta) for deferred directory metadata pass
        seen_inodes = {}  # (dev, ino) -> rel_path for hardlink detection
        excluded_dirs = []  # relative prefixes of excluded directories
        included_dirs = []  # relative prefixes of included directories
        walk_skip_dirs = []  # absolute prefixes for _walk to skip scanning
        # Normalize patterns: strip trailing slashes, and leading ones as
        # well. They are matched against the path relative to <source>
        # ("var/cache"), so "/var/cache" never matched and the directory
        # went into the backup without a word.
        if excludes:
            excludes = [pat.strip("/") for pat in excludes]
        if includes:
            includes = [pat.strip("/") for pat in includes]

        t_start = time.monotonic()

        if dry_run:
            self.logger.info("Dry run: %s", source)
        else:
            self.logger.info("Backing up %s → '%s'", source, snap_name)

        for fpath, st in _walk(source, excluded_dirs=walk_skip_dirs,
                                errors=not_backed_up):
            rel = _relative(fpath, source)
            enc_rel = self.encrypt_rel_path(rel)
            if rel != ".":
                # Check if path is inside an included directory (subtree)
                in_included = any(rel.startswith(d) for d in included_dirs)
                # Check if path matches an include pattern directly
                pat_included = includes and any(
                    fnmatch.fnmatch(rel, pat) for pat in includes)
                included = in_included or pat_included
                if not included:
                    # Skip anything inside an already-excluded directory
                    if any(rel.startswith(d) for d in excluded_dirs):
                        continue
                    if excludes and any(fnmatch.fnmatch(rel, pat) for pat in excludes):
                        # Track excluded dirs so their entire subtree is skipped
                        if stat.S_ISDIR(st.st_mode):
                            excluded_dirs.append(rel + "/")
                            # Only skip scanning if no include pattern could
                            # match anything underneath this directory.
                            if not includes or not any(
                                    pat.startswith(rel + "/") for pat in includes):
                                walk_skip_dirs.append(fpath.rstrip("/") + "/")
                        continue
                # Track included directories so their subtree is also included
                if included and stat.S_ISDIR(st.st_mode):
                    included_dirs.append(rel + "/")
            mode = st.st_mode

            # Skip directories containing a .nobackup marker
            if stat.S_ISDIR(mode) and rel != ".":
                if os.path.exists(os.path.join(fpath, ".nobackup")):
                    excluded_dirs.append(rel + "/")
                    walk_skip_dirs.append(fpath.rstrip("/") + "/")
                    continue

            # Determine entry type for logging / dry_run
            entry_type = None
            if stat.S_ISDIR(mode):
                entry_type = "dir"
            elif stat.S_ISLNK(mode):
                entry_type = "symlink"
            elif stat.S_ISREG(mode):
                ino_key = (st.st_dev, st.st_ino)
                if st.st_nlink > 1 and ino_key in seen_inodes:
                    entry_type = "hardlink"
                else:
                    entry_type = "file"
            elif special_files and (stat.S_ISBLK(mode) or stat.S_ISCHR(mode)):
                entry_type = "blockdev" if stat.S_ISBLK(mode) else "chardev"
            elif special_files and stat.S_ISFIFO(mode):
                entry_type = "fifo"
            elif special_files and stat.S_ISSOCK(mode):
                entry_type = "socket"

            if entry_type is None:
                self.logger.debug("Skipping special file %s", fpath)
                continue

            if dry_run:
                msg = f"{entry_type}\t{rel}"
                print(msg)
                # Track hardlink inodes even in dry_run so detection works
                if entry_type == "file" and stat.S_ISREG(mode) and st.st_nlink > 1:
                    seen_inodes[(st.st_dev, st.st_ino)] = rel
                continue

            # Fast path: if ctime unchanged, nothing has changed at all
            prev_ctime = self._prev_ctime(enc_rel) if prev_snap else None
            if prev_ctime is not None and prev_ctime == st.st_ctime:
                is_dir = (entry_type == "dir")
                if entry_type == "file":
                    if st.st_nlink > 1:
                        seen_inodes[ino_key] = enc_rel
                    file_count += 1
                    skipped_files += 1
                    # total_bytes is the size of the files in the
                    # snapshot, not what this run read: an unchanged
                    # follow-up snapshot listed 0 B of data.
                    total_bytes += st.st_size
                unchanged_entries.append((enc_rel, is_dir))
                if len(unchanged_entries) >= _unchanged_flush_size:
                    self.server.link_unchanged_entries(prev_snap, snap_name,
                                                       unchanged_entries)
                    unchanged_entries = []
                continue

            # Extended attributes are stored in pack mode only: that is what
            # a system backup uses, and a share does not serve them (see
            # OTPmeFsServer1.check_xattr()). Changing one changes the ctime,
            # so the fast path above does not hide it.
            entry_xattrs = None
            if repo_mode == "pack":
                entry_xattrs = read_meta(_get_xattrs, fpath,
                                        "Extended attributes")

            try:
                if entry_type == "dir":
                    meta = {
                        "type": "dir",
                        "mode": mode,
                        "uid": st.st_uid, "gid": st.st_gid,
                        "atime": st.st_atime, "mtime": st.st_mtime,
                        "acl": read_meta(_get_acl_text, fpath, "ACL"),
                        "default_acl": read_meta(_get_default_acl_text,
                                                fpath, "Default ACL"),
                        "xattrs": entry_xattrs,
                        "ctime": st.st_ctime,
                    }
                    # Reuse the previous snapshot's index entry if unchanged
                    linked = False
                    if prev_snap:
                        prev = self.server.get_entry_full(prev_snap, enc_rel)
                        cur_acl = meta["acl"]
                        cur_default_acl = meta["default_acl"]
                        if (prev
                                and prev["uid"] == st.st_uid
                                and prev["gid"] == st.st_gid
                                and stat.S_IMODE(prev["mode"]) == stat.S_IMODE(mode)
                                and prev.get("mtime") == st.st_mtime
                                and prev["acl"] == cur_acl
                                and prev.get("default_acl") == cur_default_acl):
                            linked = self.server.link_entry(prev_snap, snap_name, enc_rel,
                                                            is_dir=True, meta=meta)
                    if not linked:
                        self.server.write_entry(snap_name, enc_rel, meta)
                    dir_entries.append((rel, enc_rel, meta))

                elif entry_type == "file":
                    if st.st_nlink > 1:
                        seen_inodes[ino_key] = enc_rel
                    file_count += 1
                    blocks = []

                    # The ctime changed (else the fast path above took
                    # it), so the file is read again, even with the same
                    # mtime and size. Reusing the chunks of the previous
                    # snapshot for those took a file overwritten with
                    # the same length and its mtime set back (cp -p,
                    # rsync --inplace, tar, or on purpose) as unchanged,
                    # and kept the old content. The mtime is anyone's to
                    # set, the ctime is not. After a chmod -R this reads
                    # the files once more, the blocks are there already
                    # and nothing new is stored.
                    # Debug: on info it was 3% of a backup of 43,000
                    # small files, as with a restore.
                    self.logger.debug("Processing file: %s", fpath)
                    read_bytes = 0
                    with open(fpath, "rb") as fh:
                        while True:
                            chunk = fh.read(CHUNK_SIZE)
                            if not chunk:
                                break
                            read_bytes += len(chunk)
                            bytes_read += len(chunk)
                            total_bytes += len(chunk)
                            # Stored if the server does not have it,
                            # see _BackupSender.
                            blocks.append(sender.add_block(chunk))

                    # Did it change while we read it? By the ctime as
                    # well: the mtime and the size are anyone's to set
                    # back. What was read is kept, as borg and tar do,
                    # and it is a warning: a log or a database that is
                    # written to all the time would make every backup
                    # one that failed. The ctime stored is the one from
                    # before the read, so the next backup reads the file
                    # again (see the fast path above). Read it again
                    # here instead? A 100 GB file that is written to all
                    # the time would be read three times and be no
                    # better for it.
                    try:
                        st2 = os.lstat(fpath)
                    except FileNotFoundError:
                        # Removed while we read it: not a file of this
                        # snapshot, the same as one gone before. Not a
                        # half one either. A hardlink to it found later
                        # is the file then.
                        if seen_inodes.get(ino_key) == enc_rel:
                            del seen_inodes[ino_key]
                        file_count -= 1
                        total_bytes -= read_bytes
                        self.logger.debug("Removed while it was read: %s", fpath)
                        continue
                    if (st2.st_ctime != st.st_ctime
                            or st2.st_mtime != st.st_mtime
                            or st2.st_size != st.st_size
                            or read_bytes != st.st_size):
                        self.logger.warning("File changed while it was read: %s", fpath)
                        changed_files.append(fpath)

                    meta = {
                        "type": "file",
                        "mode": mode,
                        "uid": st.st_uid, "gid": st.st_gid,
                        "atime": st.st_atime, "mtime": st.st_mtime,
                        "ctime": st.st_ctime,
                        "acl": read_meta(_get_acl_text, fpath, "ACL"),
                        "xattrs": entry_xattrs,
                        # What the blocks hold, not what lstat said
                        # before: the two differ if it changed.
                        "size": read_bytes,
                        # The IDs of <blocks>, see write_file_entry().
                        "chunk_hashes": None,
                    }
                    if repo_mode == "pack":
                        sender.write_file_entry(snap_name, enc_rel, meta, blocks)
                    else:
                        meta["chunk_hashes"] = [block.hash() for block in blocks]
                        self.server.write_entry(snap_name, enc_rel, meta)
                        store_meta(enc_rel, meta, fpath)

                elif entry_type == "symlink":
                    prev = self.server.get_entry_full(prev_snap, enc_rel) if prev_snap else None
                    meta = {
                        "type": "symlink",
                        "mode": mode,
                        "uid": st.st_uid, "gid": st.st_gid,
                        "atime": st.st_atime, "mtime": st.st_mtime,
                        "ctime": st.st_ctime,
                        "xattrs": entry_xattrs,
                        "symlink_target": self.encrypt_symlink_target(os.readlink(fpath)),
                    }
                    if (prev
                            and prev["uid"] == st.st_uid
                            and prev["gid"] == st.st_gid
                            and self.server.link_entry(prev_snap, snap_name, enc_rel,
                                                        is_dir=False, meta=meta)):
                        pass
                    else:
                        self.server.write_entry(snap_name, enc_rel, meta)
                        if repo_mode != "pack":
                            store_meta(enc_rel, meta, fpath)

                elif entry_type == "hardlink":
                    prev = self.server.get_entry_full(prev_snap, enc_rel) if prev_snap else None
                    meta = {
                        "type": "hardlink",
                        "link_target": seen_inodes[ino_key],
                        "mode": mode,
                        "uid": st.st_uid, "gid": st.st_gid,
                        "atime": st.st_atime, "mtime": st.st_mtime,
                        "ctime": st.st_ctime,
                        "xattrs": entry_xattrs,
                    }
                    if (prev
                            and prev["uid"] == st.st_uid
                            and prev["gid"] == st.st_gid
                            and self.server.link_entry(prev_snap, snap_name, enc_rel,
                                                        is_dir=False, meta=meta)):
                        pass
                    else:
                        self.server.write_entry(snap_name, enc_rel, meta)
                        if repo_mode != "pack":
                            store_meta(enc_rel, meta, fpath)
                    continue

                elif entry_type in ("blockdev", "chardev"):
                    prev = self.server.get_entry_full(prev_snap, enc_rel) if prev_snap else None
                    meta = {
                        "type": entry_type,
                        "mode": mode,
                        "uid": st.st_uid, "gid": st.st_gid,
                        "atime": st.st_atime, "mtime": st.st_mtime,
                        "ctime": st.st_ctime,
                        "xattrs": entry_xattrs,
                        "devmajor": os.major(st.st_rdev),
                        "devminor": os.minor(st.st_rdev),
                    }
                    if (prev
                            and prev["uid"] == st.st_uid
                            and prev["gid"] == st.st_gid
                            and stat.S_IMODE(prev["mode"]) == stat.S_IMODE(mode)
                            and self.server.link_entry(prev_snap, snap_name, enc_rel,
                                                        is_dir=False, meta=meta)):
                        pass
                    else:
                        self.server.write_entry(snap_name, enc_rel, meta)
                        if repo_mode != "pack":
                            store_meta(enc_rel, meta, fpath)

                elif entry_type in ("fifo", "socket"):
                    prev = self.server.get_entry_full(prev_snap, enc_rel) if prev_snap else None
                    meta = {
                        "type": entry_type,
                        "mode": mode,
                        "uid": st.st_uid, "gid": st.st_gid,
                        "atime": st.st_atime, "mtime": st.st_mtime,
                        "ctime": st.st_ctime,
                        "xattrs": entry_xattrs,
                    }
                    if (prev
                            and prev["uid"] == st.st_uid
                            and prev["gid"] == st.st_gid
                            and stat.S_IMODE(prev["mode"]) == stat.S_IMODE(mode)
                            and self.server.link_entry(prev_snap, snap_name, enc_rel,
                                                        is_dir=False, meta=meta)):
                        pass
                    else:
                        self.server.write_entry(snap_name, enc_rel, meta)
                        if repo_mode != "pack":
                            store_meta(enc_rel, meta, fpath)

            except FileNotFoundError as exc:
                # Removed while the backup ran.
                self.logger.debug("Skipping %s: %s", fpath, exc)
            except OSError as exc:
                self.logger.warning("Skipping %s: %s", fpath, exc)
                not_backed_up.append((fpath, str(exc)))

        if dry_run:
            self._close_prev_index()
            return snap_name

        # All blocks and entries sent and answered.
        sender.flush()
        dedup_blocks = sender.dedup_blocks
        new_blocks = sender.new_blocks
        stored_bytes = sender.stored_bytes

        # Flush remaining unchanged entries
        if unchanged_entries:
            self.server.link_unchanged_entries(prev_snap, snap_name,
                                               unchanged_entries)

        # Deferred: set directory metadata deepest-first so mtime isn't
        # clobbered by later file creation in tree/.
        if dir_entries and repo_mode != "pack":
            self.logger.info("Processing changed directories: %d", len(dir_entries))
            # dir_entries is (rel, enc_rel, meta); server needs (enc_rel, meta)
            enc_dir_entries = [(enc_r, m) for _, enc_r, m in dir_entries]
            failed_dirs = self.server.set_dirs_metadata(snap_name, enc_dir_entries)
            # The server has the paths encrypted only.
            dir_paths = {enc_r: rel for rel, enc_r, _unused in dir_entries}
            for enc_r, problem in failed_dirs or []:
                rel = dir_paths.get(enc_r, enc_r)
                self.logger.warning("Metadata not stored: %s: %s", rel, problem)
                not_backed_up.append((rel, problem))

        total_mb  = total_bytes  / 1024 ** 2
        stored_mb = stored_bytes / 1024 ** 2
        saved_pct = (1 - stored_bytes / max(1, total_bytes)) * 100

        elapsed = time.monotonic() - t_start
        duration = _format_duration(elapsed)

        log_lines = []
        log_msg = _("Done: {file_count} files, {skipped_files} skipped, {new_blocks} new blocks, {dedup_blocks} dedup blocks", log=True)[1]
        log_msg = log_msg.format(file_count=file_count, skipped_files=skipped_files, new_blocks=new_blocks, dedup_blocks=dedup_blocks)
        log_lines.append(log_msg)
        # "% s" of "% saved" is no %-placeholder.
        # xgettext: no-python-format
        log_msg = _("Data: {total_mb} MiB total -> {stored_mb} MiB stored ({saved_pct}% saved)", log=True)[1]
        log_msg = log_msg.format(total_mb=f"{total_mb:.2f}",
                         stored_mb=f"{stored_mb:.2f}",
                         saved_pct=f"{saved_pct:.2f}")
        log_lines.append(log_msg)
        log_msg = _("Duration: {duration}", log=True)[1]
        log_msg = log_msg.format(duration=duration)
        log_lines.append(log_msg)
        # For the one who ran it, as the restore says what it did. Files
        # per second as well: an incremental backup reads little, and
        # how fast it goes through the files is what it takes.
        summary = _("Backed up {file_count} files, {size} in {duration} ({files_rate} files/s): read {read} ({rate}), stored {stored}")
        summary = summary.format(file_count=file_count,
                        size=_format_size(total_bytes),
                        duration=duration,
                        files_rate=int(file_count / max(elapsed, 0.001)),
                        read=_format_size(bytes_read),
                        rate=_format_rate(bytes_read, elapsed),
                        stored=_format_size(stored_bytes))
        log_lines.append(summary)
        warnings = []
        if not_backed_up:
            for path, reason in not_backed_up[:20]:
                log_msg = _("Not backed up: {path}: {reason}", log=True)[1]
                log_msg = log_msg.format(path=path, reason=reason)
                log_lines.append(log_msg)
            if len(not_backed_up) > 20:
                log_msg = _("Not backed up: {count} more entries", log=True)[1]
                log_msg = log_msg.format(count=len(not_backed_up) - 20)
                log_lines.append(log_msg)
            warning = _("{count} entries could not be backed up, see the log", log=True)[1]
            warning = warning.format(count=len(not_backed_up))
            warnings.append(warning)
        if changed_files:
            for path in changed_files[:20]:
                log_msg = _("Changed while it was read: {path}", log=True)[1]
                log_msg = log_msg.format(path=path)
                log_lines.append(log_msg)
            if len(changed_files) > 20:
                log_msg = _("Changed while it was read: {count} more files", log=True)[1]
                log_msg = log_msg.format(count=len(changed_files) - 20)
                log_lines.append(log_msg)
            warning = _("{count} files changed while they were read, see the log", log=True)[1]
            warning = warning.format(count=len(changed_files))
            warnings.append(warning)

        self._close_prev_index()
        self.server.finalize_snapshot(snap_name,
                                      total_bytes=total_bytes,
                                      stored_bytes=stored_bytes,
                                      not_backed_up=len(not_backed_up))
        log_msg = _("Snapshot: {snap_name}", log=True)[1]
        log_msg = log_msg.format(snap_name=self.server.snap_dir(snap_name))

        for line in log_lines:
            self.logger.info(line)

        # The counters are also in the log lines above. But a caller that
        # builds its own report (e.g. the backup summary report of
        # backupd) must not parse them back from the log.
        result = {
                'snap_name'     : snap_name,
                'log'           : log_lines,
                'file_count'    : file_count,
                'skipped_files' : skipped_files,
                'total_bytes'   : total_bytes,
                'stored_bytes'  : stored_bytes,
                'bytes_read'    : bytes_read,
                'duration'      : duration,
                'summary'       : summary,
                'not_backed_up' : len(not_backed_up),
                'changed_files' : len(changed_files),
                'warnings'      : warnings,
                }
        return result

    def restore(self, snap_name: str, dest: str,
                filter_path: Optional[str] = None,
                dry_run: bool = False) -> Optional[str]:
        """Restore a snapshot (or a single file/dir) to dest.

        Refuses to run with the wrong key for the repository, see
        verify_key(). Returns what was restored, with how fast, for the
        one who ran it (None on a dry run, which prints the entries).
        """
        self.server.lock_repo()
        pipeline = None
        try:
            # Say which key is wrong instead of failing somewhere in the
            # middle on a path we cannot decrypt.
            self.verify_key()
            if not dry_run:
                pipeline = _RestorePipeline(self)
            return self._restore_locked(snap_name, dest, filter_path,
                                        dry_run, pipeline)
        except BaseException:
            # No temporary files and no threads left behind by a restore
            # that ended in the middle.
            if pipeline is not None:
                pipeline.abort()
            raise
        finally:
            self.server.unlock_repo()

    def _restore_locked(self, snap_name, dest, filter_path, dry_run,
        pipeline=None):
        # From the start: asking the server for the entries is part of
        # what the restore takes.
        t_start = time.monotonic()
        filter_path = normalize_filter_path(filter_path)
        if filter_path is not None:
            self.logger.info("Restoring '%s:%s' → %s", snap_name, filter_path, dest)
        else:
            self.logger.info("Restoring '%s' → %s", snap_name, dest)

        dest = os.path.abspath(dest)

        # Encrypt filter_path for server-side prefix matching
        enc_filter = self.encrypt_rel_path(filter_path) if filter_path else None

        # Use cursor-based iteration to avoid loading all entries into RAM.
        # Determine single-file restore from the first entry.
        self.server.open_entry_cursor(snap_name, enc_filter, full=True)
        first_batch = self.server.next_entries(2)
        if not first_batch:
            self.server.close_entry_cursor()
            self.logger.warning("No entries found")
            return
        single_file = (len(first_batch) == 1 and first_batch[0]["type"] != "dir")

        restored = []  # (dst_path, entry) for deferred metadata
        deferred_hardlinks = []  # (dst_entry, link_src, entry, target) created after all files
        # The files this restore wrote. A hardlink is made only to one of
        # them, see below.
        written_files = set()
        failed = []  # (rel_path, reason) for everything that did not make it
        # (rel_path, index size, restored size) of files whose blocks do
        # not add up to the size in the index. Restored all the same, it
        # is all the snapshot has: before 2026-12-10 the index held the
        # size from before the read, so a file that changed while it was
        # read differs in an older snapshot.
        size_differs = []
        entries = 0
        file_count = 0
        restored_bytes = 0  # what the files have, written to dest
        # Directories made for the files, see below.
        made_dirs = set()

        def files_done(results):
            nonlocal restored_bytes, file_count
            for dst_entry, entry, written, error in results:
                if error is not None:
                    self.logger.warning("Failed to restore %s: %s", dst_entry, error)
                    failed.append((entry["rel_path"], str(error)))
                    continue
                restored_bytes += written
                file_count += 1
                written_files.add(os.path.normpath(dst_entry))
                if written != entry["size"]:
                    size_differs.append((entry["rel_path"],
                                        entry["size"], written))
                restored.append((dst_entry, entry))

        # Process the first batch, then continue reading
        pending = first_batch
        while pending:
            for entry in pending:
                # Decrypt rel_path from server
                entry["rel_path"] = self.decrypt_rel_path(entry["rel_path"])
                if entry.get("link_target"):
                    entry["link_target"] = self.decrypt_rel_path(entry["link_target"])
                # The target as it is in the snapshot, before it is made
                # relative to the filter: a hardlink that is not made is
                # restored from the blocks of this entry.
                snap_link_target = entry.get("link_target")
                if entry.get("symlink_target"):
                    entry["symlink_target"] = self.decrypt_symlink_target(entry["symlink_target"])
                # Compute display-relative paths after decryption
                if filter_path is not None:
                    entry["rel_path"] = _relative(entry["rel_path"], filter_path)
                    if entry.get("link_target"):
                        entry["link_target"] = _relative(entry["link_target"], filter_path)

                if single_file:
                    # Into a directory that is there, as with every other
                    # restore; else <dest> is the new name of the file.
                    # It went over the directory and failed with "Is a
                    # directory".
                    dst_entry = dest
                    if os.path.isdir(dest) and filter_path:
                        dst_entry = os.path.join(dest,
                                        os.path.basename(filter_path.rstrip("/")))
                else:
                    rel = entry["rel_path"]
                    dst_entry = os.path.join(dest, rel) if rel != "." else dest

                entry_type = entry["type"]
                entries += 1

                if dry_run:
                    rel = entry["rel_path"]
                    msg = "{entry_type}\t{rel}"
                    msg = msg.format(entry_type=entry_type, rel=rel)
                    print(msg)
                    continue

                try:
                    if entry_type == "dir":
                        os.makedirs(dst_entry, exist_ok=True)

                    elif entry_type == "symlink":
                        os.makedirs(os.path.dirname(dst_entry), exist_ok=True)
                        if os.path.lexists(dst_entry):
                            os.unlink(dst_entry)
                        os.symlink(entry["symlink_target"], dst_entry)

                    elif entry_type == "hardlink":
                        link_target = entry["link_target"]
                        link_src = os.path.join(dest, link_target)
                        deferred_hardlinks.append((dst_entry, link_src,
                                                entry, snap_link_target))
                        continue

                    elif entry_type in ("blockdev", "chardev"):
                        os.makedirs(os.path.dirname(dst_entry), exist_ok=True)
                        if os.path.lexists(dst_entry):
                            os.unlink(dst_entry)
                        dev = os.makedev(entry["devmajor"], entry["devminor"])
                        dev_mode = stat.S_IFBLK if entry_type == "blockdev" else stat.S_IFCHR
                        os.mknod(dst_entry, dev_mode | stat.S_IMODE(entry["mode"]), dev)

                    elif entry_type == "fifo":
                        os.makedirs(os.path.dirname(dst_entry), exist_ok=True)
                        if os.path.lexists(dst_entry):
                            os.unlink(dst_entry)
                        os.mkfifo(dst_entry, stat.S_IMODE(entry["mode"]))

                    elif entry_type == "socket":
                        os.makedirs(os.path.dirname(dst_entry), exist_ok=True)
                        if os.path.lexists(dst_entry):
                            os.unlink(dst_entry)
                        os.mknod(dst_entry, stat.S_IFSOCK | stat.S_IMODE(entry["mode"]))

                    elif entry_type == "file":
                        # Once per directory: a makedirs() for each file
                        # was 5% of a restore of small files.
                        dst_dir = os.path.dirname(dst_entry)
                        if dst_dir not in made_dirs:
                            os.makedirs(dst_dir, exist_ok=True)
                            if len(made_dirs) >= 10000:
                                made_dirs.clear()
                            made_dirs.add(dst_dir)
                        # On debug level: one line per file at info was
                        # 7% of a restore of small files.
                        msg = "Restoring file: {file}"
                        msg = msg.format(file=dst_entry)
                        self.logger.debug(msg)
                        # Finished later, by files_done(), with the
                        # blocks of the next files on their way.
                        pipeline.add(dst_entry, entry)
                        files_done(pipeline.done())
                        continue

                except Exception as exc:
                    # Every kind of failure, not just the two that used
                    # to be caught here (PermissionError and OSError). A
                    # block the repository does not have raises KeyError
                    # and a block that does not decrypt raises from the
                    # crypto library, and both ended the whole restore
                    # on the spot -- halfway through, with everything
                    # after the bad file not even tried.
                    self.logger.warning("Failed to restore %s: %s", dst_entry, exc)
                    failed.append((entry["rel_path"], str(exc)))
                    continue

                restored.append((dst_entry, entry))

            pending = self.server.next_entries(10000)

        if pipeline is not None:
            files_done(pipeline.finish())

        self.server.close_entry_cursor()

        # Create hardlinks now that all target files exist.
        #
        # Only to a file this restore wrote. A restore of a part of the
        # snapshot (or of the hardlink alone) has the target made
        # relative to the filter, "../alice/a", which is outside of
        # dest: the link failed if nothing was there, and if something
        # was, the hardlink went to that file, and the metadata pass
        # below set owner, mode, ACL and xattrs of the snapshot on it.
        # The same with a target whose restore failed and an old file
        # in its place. Such a hardlink is restored as a file of its
        # own from the blocks of its target, with the right content and
        # without the link.
        for dst_entry, link_src, entry, snap_link_target in deferred_hardlinks:
            try:
                os.makedirs(os.path.dirname(dst_entry), exist_ok=True)
                if os.path.normpath(link_src) in written_files:
                    if os.path.lexists(dst_entry):
                        os.unlink(dst_entry)
                    os.link(link_src, dst_entry)
                else:
                    enc_target = self.encrypt_rel_path(snap_link_target)
                    target = self.server.get_entry_full(snap_name, enc_target)
                    if not target or "file_size" not in target:
                        msg = _("The file of the hardlink is not in the snapshot: {target}")
                        msg = msg.format(target=snap_link_target)
                        raise OTPmeException(msg)
                    msg = "Restoring hardlink as a file of its own: {file}"
                    msg = msg.format(file=dst_entry)
                    self.logger.info(msg)
                    written = self._restore_file(dst_entry,
                                    {"chunk_hashes": target["chunk_hashes"]})
                    restored_bytes += written
                    file_count += 1
                    if written != target["file_size"]:
                        size_differs.append((entry["rel_path"],
                                            target["file_size"], written))
            except Exception as exc:
                self.logger.warning("Failed to restore %s: %s", dst_entry, exc)
                failed.append((entry["rel_path"], str(exc)))
                continue
            restored.append((dst_entry, entry))

        # Restore metadata (deepest first)
        #
        # Owner, mode, ACLs and extended attributes are what decides who
        # gets in. One that could not be set was said on debug level, and
        # the restore ended with "Restore complete": a file over an old
        # one whose ACL could not be removed kept the old ACL, and whoever
        # it let in still got in. Now each one is tried, and an entry with
        # one that failed is a failed entry, with what failed as reason.
        for dst_path, entry in sorted(restored, key=lambda e: e[0], reverse=True):
            if not os.path.lexists(dst_path):
                continue
            problems = []
            is_link = (entry["type"] == "symlink")
            try:
                os.lchown(dst_path, entry["uid"], entry["gid"])
            except OSError as exc:
                problems.append(f"owner: {exc.strerror}")
            is_dir = (entry["type"] == "dir")
            if not is_link:
                # Same as in set_entry_metadata(): clear first, then set what
                # this entry has. The destination may exist already, and what
                # we create inherits an ACL from a default ACL above it.
                try:
                    _remove_acl(dst_path)
                    if is_dir:
                        _remove_acl(dst_path, default=True)
                except OSError as exc:
                    problems.append(f"old ACL kept: {exc.strerror}")
                try:
                    os.chmod(dst_path, stat.S_IMODE(entry["mode"]))
                except OSError as exc:
                    problems.append(f"mode: {exc.strerror}")
                if entry.get("acl"):
                    try:
                        _set_acl_text(dst_path, entry["acl"])
                    except OSError as exc:
                        problems.append(f"ACL: {exc.strerror}")
                if entry.get("default_acl") and is_dir:
                    try:
                        _set_default_acl_text(dst_path, entry["default_acl"])
                    except OSError as exc:
                        problems.append(f"default ACL: {exc.strerror}")
            # After the chown above: that drops security.capability. Symlinks
            # get their attributes too, setxattr() does not follow the link.
            if entry.get("xattrs"):
                try:
                    _set_xattrs(dst_path, entry["xattrs"])
                except OSError as exc:
                    problems.append(f"extended attributes: {exc}")
            try:
                os.utime(dst_path, (entry["atime"], entry["mtime"]), follow_symlinks=False)
            except (OSError, AttributeError):
                pass
            if problems:
                reason = "; ".join(problems)
                self.logger.warning("Failed to restore the metadata of %s: %s",
                                    dst_path, reason)
                failed.append((entry["rel_path"], reason))

        for rel_path, index_size, written in size_differs[:20]:
            self.logger.error("Size differs: %s: index %s, restored %s",
                            rel_path, index_size, written)
        if len(size_differs) > 20:
            self.logger.error("Size differs: %s more files", len(size_differs) - 20)

        if failed:
            # Said once per entry in the log, and then raised. A restore
            # that lost 200 of 10000 files used to end with "Restore
            # complete" and a status of 0 -- nobody who ran it had a way
            # of knowing, because neither caller looks at a return
            # value and there was none.
            for rel_path, reason in failed[:20]:
                self.logger.error("Not restored: %s: %s", rel_path, reason)
            if len(failed) > 20:
                self.logger.error("Not restored: %s more entries", len(failed) - 20)
            msg = _("Restore incomplete: {failed} of {entries} entries failed, see the log")
            msg = msg.format(failed=len(failed), entries=entries)
            raise OTPmeException(msg)
        if size_differs:
            msg = _("Restore done, but {count} files differ in size from the index, see the log")
            msg = msg.format(count=len(size_differs))
            raise OTPmeException(msg)

        self.logger.info("Restore complete: %s", dest)
        if dry_run:
            return None
        elapsed = time.monotonic() - t_start
        msg = _("Restored {file_count} files, {size} in {duration} ({rate})")
        msg = msg.format(file_count=file_count,
                        size=_format_size(restored_bytes),
                        duration=_format_duration(elapsed),
                        rate=_format_rate(restored_bytes, elapsed))
        return msg

    def open_block(self, h, encrypted_blob):
        """ Decrypt a block from the server, and check that it is block
        <h>. Run in the threads of _RestorePipeline as well.

        Decrypting proves that this ciphertext is ours and unchanged, and
        nothing more -- not that it is chunk h. A block from somewhere
        else in the repository decrypts just as well, so an index that
        points at the wrong one (a repack that went wrong, an index
        rebuilt from the packs) used to put somebody else's content into
        the file without a word. The chunk id is a MAC over the plaintext
        (hash_block()), so asking is one hash per block -- and verify has
        always asked, see cmd_verify().
        """
        data = self.decrypt_block(encrypted_blob)
        if self.hash_block(data) != h:
            msg = _("Block {hash} does not hold what it should: the content has another id")
            msg = msg.format(hash=h)
            raise OTPmeException(msg)
        return data

    def _restore_file(self, dst_entry, entry):
        """ Write a file from its blocks and move it into place.

        For one file alone (a hardlink restored as a file of its own).
        The files of a restore go through _RestorePipeline, which does
        the same with the blocks of the next files on their way.

        Next to where it belongs and renamed once it is whole, because
        writing straight into the file cuts what is there to nothing
        before the first block has even arrived. A restore over a
        directory somebody is still using, with one block missing from
        the repository, used to leave the file cut off and the old
        content gone. Now the old file stays untouched until the new one
        is complete.

        What this does not cover is a crash in the middle: the rename is
        atomic, but nothing is synced before it, so a power cut can
        leave the new, empty file in place. Syncing every file would
        cost about ten times the time on a share (see data_loss_review,
        finding 6), and a restore can simply be run again.
        """
        dst_dir = os.path.dirname(dst_entry) or "."
        # mkstemp, so two restores into the same directory cannot pick
        # the same name. It creates with 0600; the metadata pass sets
        # the mode the entry is supposed to have.
        tmp_fd, tmp_path = tempfile.mkstemp(dir=dst_dir,
                                        prefix=".otpme-restore-")
        written = 0
        try:
            with os.fdopen(tmp_fd, "wb") as fh:
                for h in entry["chunk_hashes"]:
                    encrypted_blob = self.server.retrieve_block(h)
                    data = self.open_block(h, encrypted_blob)
                    fh.write(data)
                    written += len(data)
            os.replace(tmp_path, dst_entry)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        return written

    def print_contents(self, snap_name: str,
                       filter_path: Optional[str] = None,
                       full_path: bool = False,
                       recursive: bool = False) -> None:
        """Print snapshot contents chunk-wise (no RAM accumulation)."""
        filter_path = normalize_filter_path(filter_path)
        enc_filter = self.encrypt_rel_path(filter_path) if filter_path else None
        # Without --recursive the server skips what is deeper. The check
        # below stays for a server that does not know that yet.
        self.server.open_entry_cursor(snap_name, enc_filter,
                                    children=not recursive)
        try:
            found = False
            while True:
                batch = self.server.next_entries(10000)
                if not batch:
                    break
                # Decrypt rel_paths and compute display-relative paths
                filtered_batch = []
                for entry in batch:
                    entry["rel_path"] = self.decrypt_rel_path(entry["rel_path"])
                    if filter_path is not None:
                        rel = _relative(entry["rel_path"], filter_path)
                        # Without --recursive, skip entries deeper than direct children
                        if not recursive and rel != "." and "/" in rel:
                            continue
                        if not full_path:
                            entry["rel_path"] = rel
                    elif not recursive and entry["rel_path"] != "." and "/" in entry["rel_path"]:
                        continue
                    if entry.get("link_target"):
                        entry["link_target"] = self.decrypt_rel_path(entry["link_target"])
                    if entry.get("symlink_target"):
                        entry["symlink_target"] = self.decrypt_symlink_target(entry["symlink_target"])
                    filtered_batch.append(entry)
                if filtered_batch:
                    found = True
                    for line in self.format_contents(filtered_batch):
                        print(line)
            if not found:
                print("No entries found.")
        finally:
            self.server.close_entry_cursor()

    @staticmethod
    def format_contents(entries: list) -> list:
        """Format a list of snapshot entries into human-readable strings.

        Output resembles ls -l: type+perms owner:group size mtime path
        """
        _type_char = {
            "file": "-", "dir": "d", "symlink": "l", "hardlink": "h",
            "blockdev": "b", "chardev": "c", "fifo": "p", "socket": "s",
        }
        def _mode_str(mode_int):
            """Convert mode bits to rwxrwxrwx string."""
            m = stat.S_IMODE(mode_int)
            parts = []
            for shift in (6, 3, 0):
                parts.append("r" if m & (4 << shift) else "-")
                parts.append("w" if m & (2 << shift) else "-")
                parts.append("x" if m & (1 << shift) else "-")
            s = list("".join(parts))
            if m & stat.S_ISUID:
                s[2] = "s" if s[2] == "x" else "S"
            if m & stat.S_ISGID:
                s[5] = "s" if s[5] == "x" else "S"
            if m & stat.S_ISVTX:
                s[8] = "t" if s[8] == "x" else "T"
            return "".join(s)

        lines = []
        for e in entries:
            tc = _type_char.get(e["type"], "?")
            perms = _mode_str(e.get("mode", 0))
            size = e.get("size", 0)
            mtime = e.get("mtime", 0)
            mtime_str = datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M") if mtime else "                "
            rel = e["rel_path"]
            suffix = ""
            if e["type"] == "symlink":
                suffix = f" -> {e.get('symlink_target', '')}"
            elif e["type"] == "hardlink":
                suffix = f" => {e.get('link_target', '')}"
            lines.append(
                f"{tc}{perms} {e.get('uid', 0):>5}:{e.get('gid', 0):<5} {size:>10} {mtime_str}  {rel}{suffix}"
            )
        return lines


# ---------------------------------------------------------------------------
# Verify (uses both server and client)
# ---------------------------------------------------------------------------

def cmd_verify(server: BackupServer, client: BackupClient, snap_name: str) -> bool:
    server.lock_repo()
    server.load_pack_index()
    try:
        return _cmd_verify_locked(server, client, snap_name)
    finally:
        server.unlock_repo()


def _cmd_verify_locked(server: BackupServer, client: BackupClient, snap_name: str) -> bool:
    snap_id = server._resolve_snap_id(snap_name)
    if snap_id == 0:
        raise FileNotFoundError(f"Snapshot not found: {snap_name}")

    errors = 0
    checked = 0
    # Files whose blocks do not add up to the size in the index. Only
    # asked for a file whose blocks are all there and right: one with
    # a bad block is counted already.
    size_errors = 0

    for rel_path, val in server._iter_snap_index(snap_name):
        parsed = server._parse_index_entry(val)
        if parsed is None or parsed["type"] != "file":
            continue

        if server.mode == "pack":
            # Pack mode: chunk_hashes are in the index
            chunk_hashes = parsed.get("chunk_hashes", [])
        else:
            tree_path = server._tree_entry_path(rel_path, snap_name)
            try:
                lines = server._read_gz(tree_path).strip().split("\n")
                chunk_hashes = [h for h in lines[2:] if h] if len(lines) > 2 else []
            except OSError:
                logger.error("Missing tree entry for %s", rel_path)
                errors += 1
                continue

        blocks_ok = True
        file_bytes = 0
        for h in chunk_hashes:
            if not h:
                continue
            checked += 1

            # Check block exists
            if not server.block_exists(h):
                logger.error("Missing block %s  (%s)", h[:16], rel_path)
                errors += 1
                blocks_ok = False
                continue

            # Decrypt and verify hash
            try:
                encrypted_blob = server.retrieve_block(h)
                data = client.decrypt_block(encrypted_blob)
            except Exception as exc:
                logger.error("Decrypt error %s  (%s): %s", h[:16], rel_path, exc)
                errors += 1
                blocks_ok = False
                continue

            if client.hash_block(data) != h:
                logger.error("Hash mismatch %s  (%s)", h[:16], rel_path)
                errors += 1
                blocks_ok = False
                continue
            file_bytes += len(data)

        # The blocks are right, but are they all? A list that is short
        # or empty passed as OK, and restore wrote a file cut off.
        if blocks_ok and file_bytes != parsed["size"]:
            logger.error("Size mismatch %s: index %s, blocks %s",
                        rel_path, parsed["size"], file_bytes)
            size_errors += 1

    if errors == 0 and size_errors == 0:
        print(f"OK  {snap_name}: {checked} blocks verified")
        return True
    msg = f"FAILED  {snap_name}: {errors}/{checked} blocks with errors"
    if size_errors:
        msg += f", {size_errors} files with another size than in the index"
    print(msg)
    return False

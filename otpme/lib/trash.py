# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import re
import time
import datetime

try:
    import simdjson as json
except Exception:
    try:
        import ujson as json
    except Exception:
        import json

from prettytable import NONE
from prettytable import FRAME
from prettytable import PrettyTable

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import oid
from otpme.lib import stuff
from otpme.lib import backup
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import filetools
from otpme.lib import multiprocessing
from otpme.lib.audit import emit_audit
from otpme.lib.protocols.utils import register_commands
from otpme.lib.classes.object_config import ObjectConfig
from otpme.lib.daemon.clusterd import cluster_sync_object

from otpme.lib.exceptions import *

logger = config.logger

default_callback = config.get_callback()

TRASH_DIR = "{config_data_dir}/trash"
TRASH_DIR = TRASH_DIR.format(config_data_dir=config.data_dir)
DELETED_BY_FILENAME = ".deleted_by"
# What get_trash_id() makes: "<time.time()>-<uuid4>".
TRASH_ID_RE = re.compile("[0-9]+(\\.[0-9]+)?-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

REGISTER_BEFORE = []
REGISTER_AFTER = []

trash_ids = {}

commands = {
    'show'   : {
            'default'    : {
                'exists'    : {
                    'oargs'              : [
                                        'max_len',
                                        'output_fields',
                                        'sort_by',
                                        'reverse',
                                        'header',
                                        'csv',
                                        'csv_sep',
                                        ],
                    'job_type'          : 'thread',
                    },
                },
            },
    'restore'   : {
            'default'    : {
                'exists'    : {
                    'args'              : [
                                        'trash_id',
                                        ],
                    'oargs'             : [
                                        'objects',
                                        'keep_trash',
                                        ],
                    'job_type'          : 'process',
                    },
                },
            },
    'dump'   : {
            'default'    : {
                'exists'    : {
                    'args'              : [
                                        'trash_id',
                                        'object_id',
                                        ],
                    'job_type'          : 'process',
                    },
                },
            },
    'del'   : {
            'default'    : {
                'exists'    : {
                    'args'              : [
                                        'trash_id',
                                        ],
                    'job_type'          : 'thread',
                    },
                },
            },
    'empty'   : {
            'default'    : {
                'exists'    : {
                    'oargs'             : [
                                        'full',
                                        'auth_token',
                                        ],
                    'job_type'          : 'thread',
                    },
                },
            },
    }

def register():
    register_backend()
    register_commands("trash", commands)

def register_backend():
    """ Register object for the file backend. """
    backend.register_data_dir(name="trash",
                            path=TRASH_DIR,
                            drop=True,
                            perms=0o770)

def get_trash_id():
    global trash_ids
    thread_id = multiprocessing.get_id()
    try:
        trash_id = trash_ids[thread_id]
    except KeyError:
        trash_id = str(time.time()) + "-" + stuff.gen_uuid()
        trash_ids[thread_id] = trash_id
    return trash_id

def valid_trash_id(trash_id):
    """ True if <trash_id> has the form get_trash_id() gives it.

    The ID names a directory right below TRASH_DIR, and it comes from
    the client or from a peer. A path in it, "..", or an absolute one
    that os.path.join() takes in place of TRASH_DIR, would lead out of
    the trash: delete() removes that directory with all it holds, on
    every node.
    """
    if not isinstance(trash_id, str):
        return False
    return TRASH_ID_RE.fullmatch(trash_id) is not None

def get_trash_dir(trash_id=None):
    if trash_id is None:
        trash_id = get_trash_id()
    if not valid_trash_id(trash_id):
        msg = _("Invalid trash ID: {trash_id}")
        msg = msg.format(trash_id=trash_id)
        raise OTPmeException(msg)
    trash_dir = os.path.join(TRASH_DIR, trash_id)
    return trash_dir

def get_deleted_by_file(trash_id=None):
    trash_dir = get_trash_dir(trash_id)
    deleted_by_file = os.path.join(trash_dir, DELETED_BY_FILENAME)
    return deleted_by_file

def get_trash_file(object_id, trash_id=None):
    trash_dir = get_trash_dir(trash_id)
    trash_file_name = object_id.full_oid.replace("/", "+")
    trash_file = os.path.join(trash_dir, trash_file_name)
    if not os.path.exists(trash_dir):
        filetools.create_dir(trash_dir)
    return trash_file

def get_trash_data():
    trash_ids = {}
    for root, dirs, files in os.walk(TRASH_DIR):
        for x_dir in dirs:
            x_trash_id = x_dir
            # Not an entry of ours, and get_trash_dir() would refuse it.
            if not valid_trash_id(x_trash_id):
                continue
            x_dir = os.path.join(TRASH_DIR, x_dir)
            for x_root, x_dirs, x_files in os.walk(x_dir):
                if x_trash_id not in trash_ids:
                    trash_ids[x_trash_id] = []
                for x_file in x_files:
                    x_oid = x_file.replace("+", "/")
                    trash_ids[x_trash_id].append(x_oid)
    return trash_ids

def get_deleted_by(trash_id):
    deleted_by_file = get_deleted_by_file(trash_id)
    deleted_by = read_deleted_by_file(deleted_by_file)
    return deleted_by

def read_deleted_by_file(deleted_by_file):
    try:
        fd = open(deleted_by_file, "r")
    except Exception as e:
        log_msg = _("Failed to open deleted by file: {deleted_by_file}: {error}", log=True)[1]
        log_msg = log_msg.format(deleted_by_file=deleted_by_file, error=e)
        logger.warning(log_msg)
        deleted_by = "Unknown"
    else:
        try:
            deleted_by = fd.read()
        except Exception as e:
            log_msg = _("Failed to read deleted by file: {deleted_by_file}: {error}", log=True)[1]
            log_msg = log_msg.format(deleted_by_file=deleted_by_file, error=e)
            logger.warning(log_msg)
            deleted_by = "Unknown"
        finally:
            fd.close()
    return deleted_by

def read_entry(trash_id, object_id):
    # Get OID.
    object_id = oid.get(object_id)
    # Get trash file.
    trash_file = get_trash_file(object_id, trash_id=trash_id)
    # Read data from file.
    try:
        file_content = filetools.read_file(trash_file)
    except Exception as e:
        msg = _("Failed to read object from trash: {trash_file}: {error}")
        msg = msg.format(trash_file=trash_file, error=e)
        raise OTPmeException(msg) from e
    # Decode data.
    try:
        object_data = json.loads(file_content)
    except Exception as e:
        msg = _("Failed to parse JSON data from trash file: {trash_file}: {error}")
        msg = msg.format(trash_file=trash_file, error=e)
        raise OTPmeException(msg) from e
    # Get object config.
    try:
        object_config = object_data['object_config']
    except KeyError as err:
        msg = _("JSON data misses object object_config.")
        raise OTPmeException(msg) from err
    # Decrypt object config.
    object_config = ObjectConfig(object_id, object_config)
    object_config = object_config.decrypt(config.master_key)
    object_data['object_config'] = object_config
    return object_data

def write_entry(trash_id, object_id, object_data, deleted_by):
    try:
        object_config = object_data['object_config']
    except KeyError as err:
        msg = _("Missing object object_config.")
        raise OTPmeException(msg) from err
    # Encrypt object config.
    object_id = oid.get(object_id)
    object_config = ObjectConfig(object_id, object_config, encrypted=False)
    object_config = object_config.encrypt(config.master_key,
                                        update_checksums=False)
    object_data['object_config'] = object_config
    # Encode to JSON.
    file_content = json.dumps(object_data)
    # Get trash file.
    trash_file = get_trash_file(object_id, trash_id=trash_id)
    try:
        filetools.create_file(path=trash_file, content=file_content)
    except Exception as e:
        msg = _("Failed to write trash file: {object_id}: {trash_file}: {error}")
        msg = msg.format(object_id=object_id, trash_file=trash_file, error=e)
        raise OTPmeException(msg) from e
    # Get deleted by file.
    deleted_by_file = get_deleted_by_file(trash_id)
    try:
        filetools.create_file(path=deleted_by_file, content=deleted_by)
    except Exception as e:
        msg = _("Failed to write deleted by file: {object_id}: {deleted_by_file}: {error}")
        msg = msg.format(object_id=object_id, deleted_by_file=deleted_by_file, error=e)
        raise OTPmeException(msg) from e

def add(object_id, deleted_by, callback=default_callback):
    # Trash only on nodes.
    if config.host_data['type'] != "node":
        return
    # Both copies before anything is written: one that fails returns
    # False, the object is not deleted then (OTPmeObject.delete()), and
    # an entry of the first copy would stay for an object still there.
    try:
        trash_data = backup.backup_object(object_id)
        cluster_trash_data = backup.backup_object(object_id, decrypt=True)
    except Exception as e:
        msg = _("Failed to create object trash data: {object_id}: {error}")
        msg = msg.format(object_id=object_id, error=e)
        return callback.error(msg)
    trash_id = get_trash_id()
    trash_file = get_trash_file(object_id, trash_id=trash_id)
    deleted_by_file = get_deleted_by_file(trash_id)
    filetools.create_file(path=trash_file, content=trash_data)
    filetools.create_file(path=deleted_by_file, content=deleted_by)
    # Cluster trash write.
    event_data = cluster_sync_object(object_id=object_id,
                                    object_data=cluster_trash_data,
                                    trash_id=trash_id,
                                    deleted_by=deleted_by,
                                    action="trash_write")
    cluster_event = event_data[0]
    if cluster_event:
        cluster_event.wait()

def _audit_trash(event, level='info', **fields):
    """ Audit a trash operation. Nothing of it goes through an object
    method, so no @audit_log sees it.

    Only where the command ran: the other nodes repeat delete and empty
    with cluster=False, and one operation is one audit event. """
    actor = "API"
    if config.auth_token:
        actor = config.auth_token.rel_path
    emit_audit("Trash", event, level=level, actor=actor, **fields)

def _trash_entry_objects(trash_dir):
    """ The objects a trash entry holds, as their OIDs. """
    try:
        files = os.listdir(trash_dir)
    except Exception:
        return []
    return [x.replace("+", "/") for x in sorted(files)
            if x != DELETED_BY_FILENAME]

def _confirm_removal(msg, force=False, _caller="API",
    callback=default_callback):
    """ Ask before trash entries go for good: nothing brings them back.

    Only who runs the command asks (otpme-trash, _caller CLIENT), with
    -f or confirmation_policy "force" of the token not at all. OTPme
    itself never asks: restore() removes the entry it restored, the
    cluster removes what a peer removed. """
    if force:
        return True
    if _caller != "CLIENT":
        return True
    if config.auth_token:
        policy = config.auth_token.get_config_parameter("confirmation_policy")
        if policy == "force":
            return True
    answer = callback.ask(msg)
    return str(answer).lower() == "y"

def delete(trash_id=None, cluster=True, force=False, _caller="API",
    callback=default_callback, **kwargs):
    if not trash_id:
        msg = _("Need <trash_id>.")
        raise OTPmeException(msg)
    if not valid_trash_id(trash_id):
        msg = _("Invalid trash ID: {trash_id}")
        msg = msg.format(trash_id=trash_id)
        return callback.error(msg)
    trash_dir = os.path.join(TRASH_DIR, trash_id)
    if not os.path.exists(trash_dir):
        # The cluster removes what a peer removed: an entry we do not
        # have is removed already, or never got here. Said as an error,
        # the peer would send it again in every round.
        if not cluster:
            return callback.ok()
        msg = _("Unknown trash entry: {trash_id}")
        msg = msg.format(trash_id=trash_id)
        return callback.error(msg)

    deleted_by = get_deleted_by(trash_id)
    # From the cluster the permission was checked on the node where the
    # entry was removed.
    if cluster and config.auth_token and not config.auth_token.is_admin():
        deleted_by_token = f"token:{config.auth_token.rel_path}"
        if deleted_by != deleted_by_token:
            if cluster:
                _audit_trash("delete_denied", level='warning',
                            trash_id=trash_id, deleted_by=deleted_by)
            msg = _("Permission denied")
            return callback.error(msg)

    # Read before the entry is gone.
    entry_objects = _trash_entry_objects(trash_dir)
    msg = _("The entry holds: {objects}. It cannot be restored afterwards. Remove trash entry '{trash_id}' for good?: ")
    msg = msg.format(objects=", ".join(entry_objects), trash_id=trash_id)
    if not _confirm_removal(msg, force=force, _caller=_caller,
                            callback=callback):
        return callback.abort()
    try:
        filetools.remove_dir(trash_dir, recursive=True, remove_non_empty=True)
    except Exception as e:
        if cluster:
            _audit_trash("delete_failed", level='warning',
                        trash_id=trash_id, objects=",".join(entry_objects),
                        error=e)
        msg = _("Failed to delete trash ID: {trash_id}: {e}")
        msg = msg.format(trash_id=trash_id, e=e)
        # The default callback keeps nothing of it.
        logger.warning(msg)
        return callback.error(msg)
    if _caller == "CLIENT":
        msg = _("Removed trash entry: {trash_id}")
        msg = msg.format(trash_id=trash_id)
        callback.send(msg)
    if not cluster:
        return callback.ok()
    _audit_trash("deleted", trash_id=trash_id,
                objects=",".join(entry_objects), deleted_by=deleted_by)
    # Cluster trash ID deletion.
    event_data = cluster_sync_object(action="trash_delete", trash_id=trash_id)
    cluster_event = event_data[0]
    if cluster_event:
        cluster_event.wait()
    return callback.ok()

def _audit_restore(event, trash_id, restored, level='info', **fields):
    """ Audit a trash restore, see _audit_trash(). """
    _audit_trash(event, level=level, trash_id=trash_id,
                objects=",".join(restored), **fields)

def restore(trash_id=None, objects=None, keep_trash=False,
    force=False, callback=default_callback, **kwargs):
    if not trash_id:
        msg = _("Need <trash_id>.")
        raise OTPmeException(msg)
    if not valid_trash_id(trash_id):
        msg = _("Invalid trash ID: {trash_id}")
        msg = msg.format(trash_id=trash_id)
        return callback.error(msg)
    restore_objects = {}
    trash_dir = os.path.join(TRASH_DIR, trash_id)
    if not os.path.exists(trash_dir):
        msg = _("Unknown trash entry: {trash_id}")
        msg = msg.format(trash_id=trash_id)
        return callback.error(msg)

    if config.auth_token and not config.auth_token.is_admin():
        deleted_by = get_deleted_by(trash_id)
        deleted_by_token = f"token:{config.auth_token.rel_path}"
        if deleted_by != deleted_by_token:
            _audit_restore("restore_denied", trash_id, [], level='warning',
                            deleted_by=deleted_by)
            msg = _("Permission denied")
            return callback.error(msg)

    # What got written, for the audit log -- also when a later object
    # fails and leaves the entry half restored.
    restored = []

    restore_objects_count = 0
    for root, dirs, files in os.walk(trash_dir):
        for x_file in files:
            if x_file == DELETED_BY_FILENAME:
                continue
            x_oid = x_file.replace("+", "/")
            x_trash_file = os.path.join(trash_dir, x_file)
            if objects:
                if x_oid not in objects:
                    continue
            x_oid = oid.get(x_oid)
            try:
                x_list = restore_objects[x_oid.object_type]
            except KeyError:
                x_list = []
            x_list.append((x_oid, x_trash_file))
            restore_objects[x_oid.object_type] = x_list
            restore_objects_count += 1

    restore_counter = 0
    for object_type in config.object_add_order:
        try:
            x_objects = restore_objects[object_type]
        except KeyError:
            continue

        x_restore_order = {}
        for x in x_objects:
            x_oid = x[0]
            x_trash_file = x[1]
            x_path_len = len(x_oid.path.split("/"))
            x_restore_order[x_oid] = {}
            x_restore_order[x_oid]['path_len'] = x_path_len
            x_restore_order[x_oid]['trash_file'] = x_trash_file

        x_sort = lambda x: x_restore_order[x]['path_len']
        x_restore_order_sorted = sorted(x_restore_order, key=x_sort)
        for x_oid in x_restore_order_sorted:
            x_trash_file = x_restore_order[x_oid]['trash_file']
            try:
                file_content = filetools.read_file(x_trash_file)
            except Exception as e:
                _audit_restore("restore_failed", trash_id, restored,
                                level='warning', failed=x_oid,
                                reason='read_failed')
                msg = _("Failed to read object from trash: {x_trash_file}: {e}")
                msg = msg.format(x_trash_file=x_trash_file, e=e)
                return callback.error(msg)
            try:
                object_data = json.loads(file_content)
            except Exception as e:
                _audit_restore("restore_failed", trash_id, restored,
                                level='warning', failed=x_oid,
                                reason='parse_failed')
                msg = _("Failed to parse JSON data from trash file: {x_trash_file}: {e}")
                msg = msg.format(x_trash_file=x_trash_file, e=e)
                return callback.error(msg)
            try:
                restore_status = backup.restore_object(object_data,
                                                    force=force,
                                                    callback=callback)
            except Exception as e:
                config.raise_exception()
                _audit_restore("restore_failed", trash_id, restored,
                                level='warning', failed=x_oid,
                                reason='restore_failed', error=e)
                msg = _("Failed to restore object from trash: {x_oid}: {e}")
                msg = msg.format(x_oid=x_oid, e=e)
                return callback.error(msg)
            if not restore_status:
                # Refused or not confirmed. Only worth a line when
                # something before it was written already.
                if restored:
                    _audit_restore("restore_failed", trash_id, restored,
                                    level='warning', failed=x_oid,
                                    reason='aborted')
                return callback.abort()
            restored.append(str(x_oid))
            restore_counter += 1

    if not keep_trash:
        if restore_objects_count == restore_counter:
            try:
                delete(trash_id, cluster=True, callback=callback)
            except Exception as e:
                msg = _("Failed to remove trash entry: {trash_id}: {e}")
                msg = msg.format(trash_id=trash_id, e=e)
                return callback.error(msg)

    _audit_restore("restored", trash_id, restored,
                    keep_trash=bool(keep_trash))

    msg = _("Restored {restore_counter} objects.")
    msg = msg.format(restore_counter=restore_counter)
    return callback.ok(msg)

def dump(trash_id, object_id, callback=default_callback, **kwargs):
    if not trash_id:
        msg = _("Need <trash_id>.")
        raise OTPmeException(msg)
    if not valid_trash_id(trash_id):
        msg = _("Invalid trash ID: {trash_id}")
        msg = msg.format(trash_id=trash_id)
        return callback.error(msg)
    trash_dir = os.path.join(TRASH_DIR, trash_id)
    if not os.path.exists(trash_dir):
        msg = _("Unknown trash entry: {trash_id}")
        msg = msg.format(trash_id=trash_id)
        return callback.error(msg)

    if config.auth_token and not config.auth_token.is_admin():
        msg = _("Permission denied")
        return callback.error(msg)

    x_file = object_id.replace("/", "+")
    trash_file = os.path.join(trash_dir, x_file)

    try:
        file_content = filetools.read_file(trash_file)
    except Exception as e:
        msg = _("Failed to read object from trash: {trash_file}: {e}")
        msg = msg.format(trash_file=trash_file, e=e)
        return callback.error(msg)
    try:
        object_data = json.loads(file_content)
    except Exception as e:
        msg = _("Failed to parse JSON data from trash file: {trash_file}: {e}")
        msg = msg.format(trash_file=trash_file, e=e)
        return callback.error(msg)
    try:
        object_config = object_data['object_config']
    except Exception:
        msg = _("Failed to get object config for object: {object_id}")
        msg = msg.format(object_id=object_id)
        return callback.error(msg)
    return callback.ok(object_config, return_value=True)

def empty(cluster=True, auth_token=None, full=False, force=False,
    _caller="API", callback=default_callback, **kwargs):
    if not full and not auth_token:
        msg = _("Cannot empty trash without <full> or <auth_token>.")
        return callback.error(msg)
    if auth_token:
        auth_token_string = f"token:{auth_token}"
    # The entries to remove: all of them, or those of this token.
    remove_dirs = []
    for root, dirs, files in os.walk(TRASH_DIR):
        for x_dir in dirs:
            trash_dir = os.path.join(TRASH_DIR, x_dir)
            if auth_token is not None:
                deleted_by_file = os.path.join(trash_dir, DELETED_BY_FILENAME)
                deleted_by = read_deleted_by_file(deleted_by_file)
                if deleted_by != auth_token_string:
                    continue
            remove_dirs.append(x_dir)
        # The entries are the directories right below TRASH_DIR.
        break
    if not remove_dirs:
        if _caller == "CLIENT":
            msg = _("The trash is empty.")
            callback.send(msg)
        return callback.ok()
    if full:
        msg = _("This removes all {count} entries of the trash, those of every user, for good. Nothing can be restored afterwards. Empty the trash?: ")
    else:
        msg = _("This removes your {count} entries of the trash for good. Nothing can be restored afterwards. Empty the trash?: ")
    msg = msg.format(count=len(remove_dirs))
    if not _confirm_removal(msg, force=force, _caller=_caller,
                            callback=callback):
        return callback.abort()
    # The entries removed, for the audit log.
    emptied = []
    for x_dir in remove_dirs:
        trash_dir = os.path.join(TRASH_DIR, x_dir)
        try:
            filetools.remove_dir(trash_dir,
                                recursive=True,
                                remove_non_empty=True)
        except Exception as e:
            if cluster:
                _audit_trash("empty_failed", level='warning',
                            full=bool(full), owner=auth_token,
                            trash_ids=",".join(emptied),
                            failed=x_dir, error=e)
            msg = _("Failed to delete trash dir: {x_dir}: {e}")
            msg = msg.format(x_dir=x_dir, e=e)
            # The default callback keeps nothing of it.
            logger.warning(msg)
            return callback.error(msg)
        emptied.append(x_dir)
    if _caller == "CLIENT":
        msg = _("Removed trash entries: {count}")
        msg = msg.format(count=len(emptied))
        callback.send(msg)
    if not cluster:
        return callback.ok()
    _audit_trash("emptied", full=bool(full), owner=auth_token,
                trash_ids=",".join(emptied))
    # Cluster trash empty.
    trash_data = {
                    'full'          : full,
                    'auth_token'    : auth_token,
                }
    trash_data = json.dumps(trash_data)
    event_data = cluster_sync_object(action="trash_empty",
                                    trash_id="trash_empty",
                                    object_data=trash_data)
    cluster_event = event_data[0]
    if cluster_event:
        cluster_event.wait()
    return callback.ok()

def show_trash(max_len=10, border=True, header=True,
    output_fields=None, csv=False, csv_sep=";",
    callback=default_callback, **kwargs):
    """ The trash entries, newest first, as a table, or with <csv> one
    row per line with <csv_sep> between the columns. """
    if output_fields is None:
        output_fields = []
    # The rows as they go into the table, for the CSV output.
    csv_rows = []
    table_headers = [
                    "trash_id",
                    "object",
                    "deleted_by",
                    "deletion_date",
                    ]

    # Define output table using prettytable.
    table = PrettyTable(table_headers,
                        header_style="title",
                        vrules=NONE,
                        hrules=FRAME)
    table.align = "l"
    table.padding_width = 0
    table.right_padding_width = 1

    # --fields comes as typed, "trash_id,object" (see cli.list_objects()).
    if output_fields:
        output_fields = output_fields.split(",")
    else:
        output_fields = list(table_headers)
    # The table died of any other name, and the CSV left it out.
    for field_name in output_fields:
        if field_name in table_headers:
            continue
        msg = _("Unknown field: {field_name}")
        msg = msg.format(field_name=field_name)
        return callback.error(msg)

    entry_counter = 0
    for root, dirs, files in os.walk(TRASH_DIR):
        x_dirs = {}
        for x_dir in dirs:
            x_timestamp = os.path.basename(x_dir)
            x_timestamp = float(x_timestamp.split("-")[0])
            x_dirs[x_dir] = {}
            x_dirs[x_dir]['timestamp'] = x_timestamp

        x_sort = lambda x: x_dirs[x]['timestamp']
        x_dirs_sorted = sorted(x_dirs, key=x_sort, reverse=True)
        for x_dir in x_dirs_sorted:
            x_dir = os.path.join(TRASH_DIR, x_dir)
            trash_id = os.path.basename(x_dir)
            deleted_by = get_deleted_by(trash_id)
            if config.auth_token and not config.auth_token.is_admin():
                deleted_by_token = f"token:{config.auth_token.rel_path}"
                if deleted_by != deleted_by_token:
                    continue
            entry_counter += 1
            if entry_counter > max_len:
                continue
            deletion_date = float(trash_id.split("-")[0])
            deletion_date = datetime.datetime.fromtimestamp(deletion_date)
            deletion_date = deletion_date.strftime('%d.%m.%Y %H:%M:%S')
            for i in os.walk(x_dir):
                for y in i:
                    if y == x_dir:
                        continue
                    trash_id_added = False
                    for x in sorted(y):
                        if x == DELETED_BY_FILENAME:
                            continue
                        x_oid = x.replace("+", "/")
                        if trash_id_added:
                            x_row = ["", x_oid, deleted_by, deletion_date]
                        else:
                            trash_id_added = True
                            x_row = [trash_id, x_oid, deleted_by, deletion_date]
                        table.add_row(x_row)
                        # Every CSV row says its entry: without the
                        # table around it, an empty first column says
                        # nothing.
                        csv_rows.append([trash_id, x_oid, deleted_by, deletion_date])

    if entry_counter > max_len:
        msg = _("Size limit exceeded. Listed {max_len} entries out of {entry_counter}.")
        msg = msg.format(max_len=max_len, entry_counter=entry_counter)
        footer = msg
    else:
        msg = _("Total {entry_counter} entries.")
        msg = msg.format(entry_counter=entry_counter)
        footer = msg

    if csv:
        field_index = [table_headers.index(x) for x in output_fields]
        lines = []
        if header:
            lines.append(csv_sep.join(table_headers[i] for i in field_index))
        for x_row in csv_rows:
            lines.append(csv_sep.join(str(x_row[i]) for i in field_index))
        return callback.ok("\n".join(lines), return_value=True)

    # Get output string from table.
    output = table.get_string(start=0,
                        border=border,
                        header=header,
                        fields=output_fields)

    if border:
        output = "\n".join(output.split("\n")[1:-1])
    output = f"{output}\n\n{footer}"

    return callback.ok(output, return_value=True)

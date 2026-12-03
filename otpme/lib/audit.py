# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import json
import time
import socket
import logging
from functools import wraps

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import config
from otpme.lib import syslog
from otpme.lib import filetools
from otpme.lib.multiprocessing import register_atfork_method

from otpme.lib.exceptions import *

audit_loggers = {}
audit_file_loggers = {}

def emit_audit(prefix, event, level='info', **fields):
    """ Emit a structured audit event.

    Format: ``<daemon>: [<prefix> ]<event> k=v k="v with spaces" ...``.
    Used for protocol/session lifecycle events that don't go through
    the @audit_log decorator (which only covers backend object writes).
    """
    audit_logger = config.audit_logger
    if not audit_logger:
        return
    if prefix:
        head = f"{prefix} {event}"
    else:
        head = str(event)
    parts = [head]
    # The session the request is logged in with. A key of its own: many
    # events carry a session= of the session they are about, which need
    # not be this one.
    if 'auth_session' not in fields:
        fields['auth_session'] = config.auth_session_id
    for k, v in fields.items():
        if v is None or v == "":
            continue
        s = str(v)
        if any(c in s for c in (' ', '"', '\\', '=')):
            s = '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'
        parts.append(f"{k}={s}")
    msg = f"{config.daemon_name}: {' '.join(parts)}"
    if level == 'critical':
        audit_logger.critical(msg)
    elif level == 'warning':
        audit_logger.warning(msg)
    else:
        audit_logger.info(msg)

def get_audit_file_logger(logfile=None):
    """ Audit logger writing to file.

    Where no audit log server is configured this is where the events
    go, so that they are written down somewhere rather than dropped.
    Cached per process like the one above, because building it opens
    the file and writes a banner.

    logfile: another file than audit.log in the log directory, for one
    that runs as another user (the FreeRADIUS module).
    """
    from otpme.lib import log
    global audit_file_loggers
    if logfile is None:
        logfile = os.path.join(config.log_dir, "audit.log")
    proc_pid = os.getpid()
    try:
        return audit_file_loggers[proc_pid]
    except KeyError:
        pass
    try:
        audit_logger = log.get_logger(log_name="audit",
                                    pid=proc_pid,
                                    banner=True,
                                    logfile=logfile,
                                    level="DEBUG",
                                    color_logs=False,
                                    timestamps=True)
    except Exception as e:
        # Not being able to write the audit log must not stop whoever
        # asked for it from doing its job.
        log_msg = _("Failed to get audit file logger: {e}", log=True)[1]
        log_msg = log_msg.format(e=e)
        config.logger.warning(log_msg)
        return
    audit_file_loggers[proc_pid] = audit_logger
    return audit_logger

def atfork_cleanup():
    global audit_loggers
    global audit_file_loggers
    audit_loggers.clear()
    audit_file_loggers.clear()
    if config.daemon_name == "agent":
        return
    try:
        audit_logger = get_audit_logger()
    except Exception as e:
        log_msg = _("Failed to get audit logger: {e}", log=True)[1]
        log_msg = log_msg.format(e=e)
        config.logger.warning(log_msg)
        audit_logger = None
    # If no audit logger is configured, use file logging.
    if not audit_logger:
        audit_logger = get_audit_file_logger()
    config.audit_logger = audit_logger
register_atfork_method(atfork_cleanup)

def hide_sensitive_value(log_args, log_kwargs):
    """ Take the value of a sensitive config parameter out of what
    set_config_param() was called with. The audit log goes to a log
    server, and the changelog does not have the value either. """
    if 'parameter' in log_kwargs:
        parameter = log_kwargs['parameter']
        value_pos = 0
    elif log_args:
        parameter = log_args[0]
        value_pos = 1
    else:
        return
    try:
        para_data = config.get_config_parameter(parameter)
    except Exception:
        # Not registered, so nobody knows if it is one.
        para_data = {'sensitive':True}
    if not para_data.get('sensitive', False):
        return
    if 'value' in log_kwargs:
        log_kwargs['value'] = "<hidden>"
    elif len(log_args) > value_pos:
        log_args[value_pos] = "<hidden>"

def audit_log(ignore_args=None, ignore_api_calls=False):
    """ Decorator to handle object lock. """
    def wrapper(f):
        @wraps(f)
        def wrapped(self, *f_args, **f_kwargs):
            _ignore_args = [
                            'verbose_level',
                            'force',
                            'callback',
                            '_caller',
                            'run_policies',
                            ]
            try:
                callback = f_kwargs['callback']
            except KeyError:
                callback = None
            try:
                no_audit_log = f_kwargs['no_audit_log']
            except KeyError:
                no_audit_log = False
            if not no_audit_log:
                audit_logger = config.audit_logger
            # Call given class method.
            try:
                result = f(self, *f_args, **f_kwargs)
            except Exception:
                raise

            if no_audit_log:
                return result

            if not audit_logger:
                return result

            func_name = f.__name__
            log_args = list(f_args)
            log_kwargs = dict(f_kwargs)
            if func_name == "set_config_param":
                hide_sensitive_value(log_args, log_kwargs)
            if ignore_args is not None:
                for kwarg in ignore_args:
                    try:
                        log_kwargs.pop(kwarg)
                    except KeyError:
                        pass
            for kwarg in _ignore_args:
                try:
                    log_kwargs.pop(kwarg)
                except KeyError:
                    pass
            if config.auth_token:
                auth_token = config.auth_token.rel_path
            else:
                if ignore_api_calls:
                    return result
                auth_token = "API"

            job_client = "Unknown client"
            job_error = "Unknown error"
            if callback:
                job_client = callback.job.client
                try:
                    job_error = callback.job.exit_info['last_error']
                except KeyError:
                    pass

            # The session_id, not the UUID, see config.auth_session_id.
            auth_session = config.auth_session_id or "-"

            if result is False:
                audit_msg = _("[{pid}] Client: {client}: Token: {token}: Session: {session}: Job failed ({error}): Data: {func} {self} {args} {kwargs}", log=True)[1]
                audit_msg = audit_msg.format(pid=os.getpid(), client=job_client, token=auth_token, session=auth_session, error=job_error, func=func_name, self=self, args=log_args, kwargs=log_kwargs)
            else:
                audit_msg = _("[{pid}] Client: {client}: Token: {token}: Session: {session}: Data: {func} {self} {args} {kwargs}", log=True)[1]
                audit_msg = audit_msg.format(pid=os.getpid(), client=job_client, token=auth_token, session=auth_session, func=func_name, self=self, args=log_args, kwargs=log_kwargs)
            audit_logger.info(audit_msg)
            return result
        return wrapped
    return wrapper

def spool_record(record):
    import pwd
    import grp
    from otpme.lib import config
    logger = config.logger
    spool_dir = config.audit_log_spool_dir
    if not os.path.exists(spool_dir):
        return
    record_data = {
                    'created'   : record.created,
                    'loglevel'  : record.levelname,
                    'message'   : record.msg,
                }
    record_data = json.dumps(record_data)
    record_data = record_data.encode()
    while True:
        spool_file = os.path.join(spool_dir, str(time.time_ns()))
        try:
            fd = os.open(spool_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.write(fd, record_data)
            os.close(fd)
        except FileExistsError:
            continue
        except Exception as e:
            log_msg = _("Failed to create audit log spool file: {file}: {error}", log=True)[1]
            log_msg = log_msg.format(file=spool_file, error=e)
            logger.warning(log_msg)
            return
        break
    # Set ownership.
    uid = pwd.getpwnam(config.user).pw_uid
    gid = grp.getgrnam(config.group).gr_gid
    os.chown(spool_file, uid, gid)

def process_spooled_logs():
    logger = config.logger
    spool_dir = config.audit_log_spool_dir
    if not os.path.exists(spool_dir):
        return
    try:
        spool_files = os.listdir(spool_dir)
    except Exception as e:
        log_msg = _("Failed to read spool dir: {dir}: {error}", log=True)[1]
        log_msg = log_msg.format(dir=spool_dir, error=e)
        logger.warning(log_msg)
        return
    if not spool_files:
        return
    try:
        audit_logger = get_audit_logger(no_spool=True, exception_on_emit=True)
    except Exception as e:
        log_msg = _("Failed to get audit logger: {error}", log=True)[1]
        log_msg = log_msg.format(error=e)
        logger.warning(log_msg)
        return
    for x in spool_files:
        spool_file = os.path.join(spool_dir, x)
        try:
            spool_data = filetools.read_file(spool_file)
        except Exception as e:
            log_msg = _("Failed to read log spool file: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            logger.warning(log_msg)
            continue
        try:
            spool_data = json.loads(spool_data)
        except Exception as e:
            log_msg = _("Failed to load log spool data: {file}: {error}", log=True)[1]
            log_msg = log_msg.format(file=spool_file, error=e)
            logger.warning(log_msg)
            continue
        try:
            timestamp = spool_data['created']
            loglevel = spool_data['loglevel']
            message = spool_data['message']
        except KeyError:
            log_msg = _("Got invalid log entry: {file}", log=True)[1]
            log_msg = log_msg.format(file=spool_file)
            logger.warning(log_msg)
            continue
        log_message = _("LOG_RESEND: {timestamp}: {message}")
        log_message = log_message.format(timestamp=timestamp, message=message)
        try:
            log_method = getattr(audit_logger, loglevel.lower())
        except Exception:
            log_msg = _("Invalid loglevel: {level}: {file}", log=True)[1]
            log_msg = log_msg.format(level=loglevel, file=spool_file)
            logger.warning(log_msg)
            continue
        try:
            log_method(log_message)
        except Exception as e:
            log_msg = _("Failed to resend log message: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            logger.warning(log_msg)
            if isinstance(e, socket.error):
                break
            continue
        try:
            os.remove(spool_file)
        except Exception as e:
            log_msg = _("Failed to remove spool file: {file}: {error}", log=True)[1]
            log_msg = log_msg.format(file=spool_file, error=e)
            logger.warning(log_msg)

    for handler in audit_logger.handlers:
        try:
            handler.close()
        except Exception:
            pass

def get_audit_logger(no_spool=False, exception_on_emit=False):
    """ Get audit logger. """
    global audit_loggers
    if not config.audit_log_enabled:
        return
    if not config.audit_log_server:
        return
    proc_pid = os.getpid()
    try:
        audit_logger = audit_loggers[proc_pid]
    except KeyError:
        audit_logger = None
    else:
        return audit_logger
    logger = config.logger
    address = config.audit_log_server
    facility = config.audit_log_facility
    relp = False
    if config.audit_log_protocol == "relp":
        relp = True
    ca_cert_file = None
    ca_cert_file = None
    client_key_file = None
    client_cert_file = None
    use_ssl = config.audit_log_use_tls
    if no_spool:
        spool_method = None
    else:
        spool_method = spool_record
    if use_ssl:
        ca_cert_file = config.audit_log_ca_cert
        if not ca_cert_file:
            log_msg = _("Cannot start audit log. Site misses CA cert.", log=True)[1]
            logger.warning(log_msg)
            return
        if config.audit_log_use_client_cert:
            client_cert_file = config.audit_log_cert
            client_key_file = config.audit_log_key
            if not client_cert_file:
                log_msg = _("Cannot start audit log. Node misses client cert.", log=True)[1]
                logger.warning(log_msg)
                return
            if not client_key_file:
                log_msg = _("Cannot start audit log. Node misses client key.", log=True)[1]
                logger.warning(log_msg)
                return
    log_handler = syslog.get_log_handler(address=address,
                                        use_ssl=use_ssl,
                                        ca_cert_file=ca_cert_file,
                                        client_cert_file=client_cert_file,
                                        client_key_file=client_key_file,
                                        facility=facility,
                                        relp=relp,
                                        spool_method=spool_method,
                                        exception_on_emit=exception_on_emit)
    audit_logger = logging.getLogger('OTPme-audit')
    audit_logger.setLevel(logging.DEBUG)
    if audit_logger.hasHandlers():
        audit_logger.handlers.clear()
    audit_logger.addHandler(log_handler)
    audit_loggers[proc_pid] = audit_logger
    return audit_logger

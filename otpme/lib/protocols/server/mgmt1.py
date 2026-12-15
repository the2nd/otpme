# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time
import signal
import pprint
import hashlib
import datetime
import threading
import setproctitle

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import re
from otpme.lib import oid
from otpme.lib import cli
from otpme.lib import json
from otpme.lib import cache
from otpme.lib import config
from otpme.lib.otpme_acl import denied_msg
from otpme.lib import backup
from otpme.lib import backend
from otpme.lib import jwt as _jwt
from otpme.lib.humanize import units
from otpme.lib import multiprocessing
from otpme.lib.encoding.base import decode
from otpme.lib.encryption.rsa import RSAKey
from otpme.lib.protocols import status_codes
from otpme.lib.job.otpme_job import OTPmeJob
#from otpme.lib.register import register_module
from otpme.lib.protocols.utils import send_msg
from otpme.lib.protocols.utils import register_protocol_commands
from otpme.lib.protocols.otpme_server import OTPmeServer1
from otpme.lib.classes.site import get_site_admin_blacklist
from otpme.lib.policy.idrange.idrange import get_policy_for
from otpme.lib.classes.data_objects.otpme_job import OTPmeTreeJob

from otpme.lib.exceptions import *

logger = config.logger
default_callback = config.get_callback()

sub_types = {}
command_map = {}

# The columns of a line of otpme-tool mass_object_add, per object type,
# the type itself included (see mass_object_add()).
MASS_ADD_COLUMNS = {
                'user'  : 10,
                'group' : 4,
                'role'  : 5,
                }

def interleave_by_group(work_plan):
    """ The users of a work plan with their default groups taking turns.

    Adding a user takes the object lock of its default group twice. With
    the users of a group one after the other, all workers want the same
    lock: of 16 workers 3.6 were waiting on average, up to 12, and the
    time per user went from 0.32 to 0.76 seconds. In turns it was 0.2
    waiting and 0.32 seconds still after 1400 users (14 groups of 1000
    users, measured 2026-11-21).

    Only within a run of users: the job waits for one type to finish
    before the next begins, so what a line depends on stays before it.
    The users of a group keep their order.
    """
    result = []
    start = 0
    while start < len(work_plan):
        object_type = work_plan[start][0]
        end = start
        while end < len(work_plan) and work_plan[end][0] == object_type:
            end += 1
        run = work_plan[start:end]
        start = end
        if object_type != "user":
            result += run
            continue
        by_group = {}
        for x in run:
            by_group.setdefault(x[2].get('group'), []).append(x)
        longest = max(len(x) for x in by_group.values())
        for i in range(longest):
            for members in by_group.values():
                if i < len(members):
                    result.append(members[i])
    return result

def mass_add_summary(added, failures, verify_only=False, start_time=None,
    end_time=None, callback=default_callback):
    """ What otpme-tool mass_object_add ends with: how many objects were
    added (or, with --verify-only, can be), and every line that was not,
    with why. With failures it ends as an error, so a script running it
    sees that something was left out.

    With <start_time> and <end_time> also how long it took. These come
    last, so a long list of failures does not push them out of sight. """
    if verify_only:
        msg = _("CSV checked: {count} object(s) can be added, {failed} cannot.")
    else:
        msg = _("Added {count} object(s), {failed} not added.")
    msg = msg.format(count=added, failed=len(failures))
    lines = [msg]
    if failures:
        lines.append(_("Not added:"))
        lines += [f"  {x}" for x in failures]
    if start_time is not None and end_time is not None:
        duration = end_time - start_time
        rate = added / duration if duration > 0 else 0
        time_format = '%Y-%m-%d %H:%M:%S'
        start = datetime.datetime.fromtimestamp(start_time).strftime(time_format)
        end = datetime.datetime.fromtimestamp(end_time).strftime(time_format)
        duration = ":".join(units.int2time(duration, time_unit="s", exact_only=False))
        lines.append(_("Start time: {time}").format(time=start))
        lines.append(_("End time: {time}").format(time=end))
        lines.append(_("Duration: {duration}").format(duration=duration))
        lines.append(_("Objects/s: {rate:.2f}").format(rate=rate))
    if failures:
        return callback.error("\n".join(lines))
    return callback.ok("\n".join(lines))

# What otpme-tool search hands a user who is not an admin: what names an
# object and nothing about what is in it. The others (ldif, path,
# checksum, ...) are an admin's.
SEARCH_PUBLIC_RETURN_TYPES = ["uuid", "name", "read_oid", "full_oid"]

# All valid commands.
valid_commands = [
                'job',
                'tool',
                'trash',
                'deploy',
                'inventory',
                'backend',
                'stop_job',
                'move_object',
                'mass_object_add',
                'change_user_default_group',
                #'dump_index',
                #'dump_object',
                'do_reauth',
                'reset_reauth',
                'delete_object',
                'get_share',
                'get_shares',
                'get_pass_cache',
                'get_token_type',
                'get_policy_type',
                'check_duplicate_ids',
                ]

REGISTER_BEFORE = []
REGISTER_AFTER = [
                'otpme.lib.classes.realm',
                'otpme.lib.protocols.otpme_server',
                'otpme.lib.classes.data_objects.data_revision',
                ]

PROTOCOL_VERSION = "OTPme-mgmt-1.0"

def register():
    config.register_otpme_protocol("mgmtd", PROTOCOL_VERSION, server=True)
    # Object classes may be registered before us. So we have to register
    # their commands now.
    register_protocol_commands(PROTOCOL_VERSION)

def auth_session_valid(session_uuid):
    """ Check that the session of a connection exists and is not expired.

    authd removes expired sessions, but only once a minute (or later,
    see AuthDaemon.outdate_sessions()). Until then the session still
    exists and must be refused here. Read only: removing it is left
    to authd, not done in the middle of some command.

    last_used is read from the backend on each access, so a session
    from the cache does not have an old one.
    """
    try:
        session = backend.get_object(object_type="session",
                                    uuid=session_uuid)
    except Exception as e:
        log_msg = _("Failed to load session: {session_uuid}: {error}", log=True)[1]
        log_msg = log_msg.format(session_uuid=session_uuid, error=e)
        logger.warning(log_msg)
        return False
    if not session:
        return False
    now = time.time()
    if now > session.expire_time():
        return False
    unused_expire_time = session.unused_expire_time()
    if unused_expire_time and now > unused_expire_time:
        return False
    return True

class OTPmeMgmtP1(OTPmeServer1):
    """ Class that implements OTPme-mgmt-1.0 """
    def __init__(self, **kwargs):
        # Our name
        self.name = "mgmtd"
        # The protocol we support
        self.protocol = PROTOCOL_VERSION
        # Indicates parent class that we need an authenticated user.
        self.require_auth = "user"
        self.require_preauth = True
        # The accessgroup we authenticate users against.
        self.access_group = config.mgmt_access_group
        # Indicates parent class to require a client certificate.
        self.require_client_cert = True
        # Autodetect in auth handler if SOTP should be checked.
        self.allow_sotp_auth = None
        # mgmtd requires login via SOTP.
        self.require_sotp_auth = True
        self.sotp_ag_auth = False
        self.supports_sotp_signing = True
        # Will hold all running jobs
        self.jobs = {}
        self.running_jobs = {}
        self.job_queries = {}
        self.job_exit_status = {}
        self.job_callbacks = {}
        self.use_cached_objects = False
        self.check_user_disabled = True
        self.check_token_disabled = True
        # Max jobs per client.
        self.max_jobs = 3
        # Mass add worker pool (populated for the duration of a
        # mass_object_add call; signal handlers reach into them to
        # drain on SIGTERM/SIGINT).
        self.mass_add_workers = []
        self.mass_add_work_queue = None
        self.mass_add_result_queue = None
        # Our PID.
        self.pid = None
        # Event to handle jobs.
        self.new_job_event = None
        self.new_message_event = None
        # Management server requires master node.
        self.require_master_node = True
        # Original (on impersonate_token) auth token.
        self.org_auth_token = None
        self.org_auth_user = None
        # call parent class init
        OTPmeServer1.__init__(self, **kwargs)

    def _pre_init(self, *args, **kwargs):
        """ Init protocol handler. """
        # Our PID.
        self.pid = os.getpid()
        # Set signal handler.
        signal.signal(signal.SIGTERM, self.signal_handler)
        signal.signal(signal.SIGINT, self.signal_handler)
        # Event to handle jobs.
        self.new_job_event = threading.Event()
        self.new_message_event = threading.Event()
        # Start thread to handle jobs.
        multiprocessing.start_thread(name=self.name,
                                    target=self.handle_jobs,
                                    daemon=True)

    def signal_handler(self, _signal, frame):
        """ Exit on signal. """
        if _signal != 15:
            return
        # Act only on our own PID.
        if os.getpid() != self.pid:
            return
        log_msg = _("Received SIGTERM.", log=True)[1]
        self.logger.info(log_msg)

        for job_uuid in dict(self.jobs):
            job = self.jobs[job_uuid]
            if not job.start_process:
                try:
                    self.jobs.pop(job_uuid)
                except KeyError:
                    pass
                job.close()
                continue
            if not job.is_alive():
                continue
            # Sent stop signal to job.
            job.stop(signal=15)
        while True:
            jobs_stopped = True
            for job_uuid in dict(self.jobs):
                job = self.jobs[job_uuid]
                if not job.is_alive():
                    try:
                        self.jobs.pop(job_uuid)
                    except KeyError:
                        pass
                    job.close()
                    continue
                jobs_stopped = False
                time.sleep(0.01)
            if jobs_stopped:
                break
        self._close()
        # Call parent class protocol handler.
        super().signal_handler(_signal, frame)
        # Using sys.exit() may result in hanging process.
        os._exit(0)

    def handle_jobs(self):
        """ Handle job queries when in daemon mode. """
        while True:
            if len(self.running_jobs) == 0:
                # Wait for wakeup by new job.
                if self.new_job_event:
                    self.new_job_event.wait()
                    self.new_job_event.clear()
            # Handle job queries.
            for job_uuid in dict(self.running_jobs):
                self._handle_job_queries(job_uuid)

    def _handle_job_queries(self, job_uuid, timeout=0.1):
        """ Receive job messages and join job process on exit. """
        try:
            job = self.running_jobs[job_uuid]
        except Exception:
            return
        # Get comm handler to communicate with job.
        job_comm_handler = job.comm_queue.get_handler("client")
        # Get message/message from job.
        try:
            sender, \
            command, \
            callback_message = job_comm_handler.recv(timeout=timeout)
        except TimeoutReached:
            command = None
        except QueueClosed:
            command = None
        except ExitOnSignal:
            command = None
        if command and command != "job_end":
            try:
                job_queries = self.job_queries[job_uuid]
            except Exception:
                job_queries = []
                self.job_queries[job_uuid] = job_queries
            message = {'command':command, 'message':callback_message}
            job_queries.append(message)
            if self.new_message_event:
                self.new_message_event.set()
            return True
        if job.is_alive():
            return True
        # Check if we got a termination message that should be printed.
        if job.term_message:
            exit_message = job.term_message
        else:
            # If not try to get job exit message.
            try:
                exit_message = job.exit_info['exit_message']
            except KeyError:
                exit_message = ""
        # Get job exit code.
        try:
            exit_status = job.exit_info['exit_status']
        except KeyError:
            exit_status = False
        self.job_exit_status[job_uuid] = {}
        self.job_exit_status[job_uuid]['exit_status'] = exit_status
        self.job_exit_status[job_uuid]['exit_message'] = exit_message
        self.job_exit_status[job_uuid]['objects_written'] = job.objects_written.value
        # Close job.
        job.close()
        if self.new_message_event:
            self.new_message_event.set()
        if not config.use_api:
            multiprocessing.del_master_failover_blocker(job_uuid)
        try:
            self.running_jobs.pop(job_uuid)
        except KeyError:
            pass

    def get_method_args(self, command_args, args, _args, opt_args, _opt_args, _dargs):
        """ Return requested args from command_args + global args """
        _method_args = {}
        # Method arguments that will be passed to all methods (if present)
        global_args = [ 'force', 'verbose_level' ]
        # API callers that are allowed from remote. Class methods use them to
        # decide e.g. which format the return value must have.
        api_callers = [ 'CLIENT', 'RAPI' ]

        try:
            config.no_backend_writes = command_args.pop("_no_backend_writes")
        except KeyError:
            config.no_backend_writes = False

        # Custom changelog text (--changelog). Consumed by the object_changelog
        # decorator, not passed to the command method itself. Fall back to any
        # value already set on config (e.g. API mode where the command does not
        # round-trip through the client protocol).
        config.changelog = command_args.pop("changelog", config.changelog)

        # Get global method args.
        for a in global_args:
            try:
                _method_args[a] = command_args.pop(a)
            except Exception:
                pass

        # Get mandatory args.
        for a in _args:
            if a in global_args:
                continue
            try:
                _method_args[a] = command_args.pop(a)
            except KeyError:
                try:
                    _method_args[a] = args[a]
                except KeyError:
                    try:
                        _method_args[a] = _dargs[a]
                    except KeyError as err:
                        # If args and command_args misses a required arg the
                        # command is incomplete.
                        msg = _("Missing required argument: {arg}")
                        msg = msg.format(arg=a)
                        raise OTPmeException(msg) from err

        # Get optional args.
        for a in _opt_args:
            if a in global_args:
                continue
            if a in args:
                continue
            try:
                _method_args[a] = command_args.pop(a)
            except KeyError:
                try:
                    _method_args[a] = opt_args[a]
                except KeyError:
                    try:
                        _method_args[a] = _dargs[a]
                    except KeyError:
                        pass

        for a in _dargs:
            if a in _method_args:
                continue
            _method_args[a] = _dargs[a]

        # Make sure we pass only allowed API callers.
        try:
            _caller = command_args['_caller']
        except Exception:
            _caller = "CLIENT"

        if _caller not in api_callers:
            log_msg = _("Request contains invalid API caller: {caller}", log=True)[1]
            log_msg = log_msg.format(caller=_caller)
            self.logger.warning(log_msg)
            _caller = "CLIENT"

        _method_args['_caller'] = _caller

        return _method_args

    def start_job(self, name, target_method, args=None, _args=None, opt_args=None,
        _opt_args=None, _dargs=None, command_args=None, thread=True, process=False,
        cache_update_interval=None):
        """ Start command as child process. """
        if args is None:
            args = {}
        if _args is None:
            _args = []
        if opt_args is None:
            opt_args = {}
        if _opt_args is None:
            _opt_args = []
        if _dargs is None:
            _dargs = {}
        if command_args is None:
            command_args = {}
        if len(self.running_jobs) >= self.max_jobs:
            job_response = _("Max jobs reached ({max})")
            job_response = job_response.format(max=self.max_jobs)
            return False, job_response
        # Get method args from command_args
        try:
            _method_args = self.get_method_args(command_args, args, _args, opt_args, _opt_args, _dargs)
        except Exception as e:
            job_status = False
            job_response = _("Failed to get arguments: {e}")
            job_response = job_response.format(e=e)
            return job_status, job_response

        _caller = _method_args['_caller']

        # Get timeout arg.
        try:
            job_timeout = command_args['job_timeout']
        except Exception:
            job_status = False
            job_response = _("Job request missing timeout parameter: {name}")
            job_response = job_response.format(name=name)
            return job_status, job_response
        # Get lock args.
        try:
            lock_wait_timeout = command_args['lock_wait_timeout']
        except Exception:
            job_status = False
            job_response = "Job request missing lock parameters."
            return job_status, job_response

        if config.use_api:
            debug_as_thread = False
            if config.debug_level("debug_timings") > 0:
                debug_as_thread = True
            if config.debug_level("debug_profile") > 0:
                debug_as_thread = True
            if debug_as_thread:
                process = False
                thread = True

        # Create job
        job = OTPmeJob(name=name,
                    target_method=target_method,
                    args=_method_args,
                    client=self.client,
                    thread=thread,
                    process=process,
                    timeout=job_timeout,
                    lock_wait_timeout=lock_wait_timeout,
                    cache_update_interval=cache_update_interval,
                    _caller=_caller)

        if not config.use_api:
            try:
                self.check_cluster_status()
            except Exception as e:
                message = str(e)
                status = status_codes.CLUSTER_NOT_READY
                return self.build_response(status, message)
            try:
                current_master_node = multiprocessing.master_node['master']
            except Exception:
                current_master_node = None
            if current_master_node != config.host_data['name']:
                message = _("Please connect to master node.")
                status = status_codes.CLUSTER_NOT_READY
                return self.build_response(status, message)

        if thread or process:
            # Start job
            job_response = job.start()
            # Add job to our job list
            self.jobs[job.uuid] = job
            self.running_jobs[job.uuid] = job
            # Prevent master failover while the job is running.
            if not config.use_api:
                auth_token = "API"
                if config.auth_token:
                    auth_token = config.auth_token.rel_path
                multiprocessing.add_master_failover_blocker(name,
                                                blocker_id=job.uuid,
                                                auth_token=auth_token,
                                                pid=job.pid)
            # Wakeup job handler thread.
            if self.new_job_event:
                self.new_job_event.set()
        else:
            job_response = job.start()

        return job_response

    def handle_job(self, job_uuid, callbacks=None, stop=False):
        """ Handle command job. """
        if callbacks is None:
            callbacks = {}
        job_status = True
        try:
            job = self.jobs[job_uuid]
        except Exception:
            msg = _("Unknown job: {uuid}")
            msg = msg.format(uuid=job_uuid)
            return False, msg

        # Make sure we have at least an empty keepalive message.
        job_response = send_msg(job_id=job.uuid)

        if stop and job.is_alive():
            try:
                job.stop()
                job_status = True
                stop_result = True
            except JobNotStoppable as e:
                job_status = True
                stop_result = False
                stop_message = _("Failed to stop job: {error}")
                stop_message = stop_message.format(error=e)
            except Exception as e:
                job_status = False
                stop_result = False
                stop_message = _("Terminating job '{name}' ({pid}) failed: {error}")
                stop_message = stop_message.format(name=job.name, pid=job.pid, error=e)
            while job.is_alive():
                time.sleep(0.001)
            if not stop_result:
                job_response['message'] = [stop_result, stop_message]
                return job_status, job_response

        # FIXME: How to implement sending of stop_job command in OTPmeClient()
        #        without responding to keepalive (MSG) messages!?!
        # We need a short keepalive interval to catch stop_job
        # commands from peer.
        keepalive_count = 0
        keepalive_interval = 0.5

        # Get comm handler to communicate with job.
        job_comm_handler = job.comm_queue.get_handler("client")
        # Handle job.
        while True:
            # Get job callbacks.
            if job.is_alive() and callbacks:
                if job_uuid not in self.job_callbacks:
                    self.job_callbacks[job_uuid] = []
                self.job_callbacks[job_uuid].append(callbacks)
                callbacks = None

            # Handle job queries.
            if config.use_api:
                while True:
                    job_queries = False
                    jobs_running = False
                    for job_uuid in dict(self.running_jobs):
                        if self._handle_job_queries(job_uuid) is True:
                            jobs_running = True
                        if job_uuid in self.job_queries:
                            job_queries = True
                    # Continue if no job is running.
                    if not jobs_running:
                        break
                    # Continue if there are job queries
                    if job_queries:
                        break

            # Get job messages/queries.
            try:
                message = self.job_queries[job_uuid].pop(0)
            except Exception:
                message = None
            if message is not None:
                callback_message = message['message']
                job_response = callback_message
                return job_status, job_response

            # Process callbacks.
            try:
                job_callbacks = self.job_callbacks.pop(job_uuid)
            except Exception:
                job_callbacks = []
            for x in job_callbacks:
                for answer_id in x:
                    callback_answer = x[answer_id]
                    # Send answer to job.
                    try:
                        job_comm_handler.send(recipient="callback",
                                        command=answer_id,
                                        data=callback_answer)
                    except TimeoutReached:
                        pass
                    except ExitOnSignal:
                        pass

            # Wait for wakeup by job.
            if job.is_alive() and self.new_message_event:
                self.new_message_event.wait(timeout=keepalive_interval)
                self.new_message_event.clear()

            # Check if we reached the keepalive interval
            if keepalive_count >= keepalive_interval:
                break

            keepalive_count += 1

            if job.is_alive():
                continue

            try:
                job_status = self.job_exit_status[job_uuid]['exit_status']
            except Exception:
                continue
            try:
                job_response = self.job_exit_status[job_uuid]['exit_message']
            except Exception:
                continue
            try:
                objects_written = self.job_exit_status[job_uuid]['objects_written']
            except Exception:
                continue

            if objects_written:
                config.update_data_revision()

            # Close job queues etc.
            job.close()

            # Remove job from list if its no longer alive.
            try:
                self.jobs.pop(job.uuid)
            except KeyError:
                pass

            # FIXME: do we still need this?
            ## Update auth token if needed. There is also some code to update
            ## the auth token in OTPmeObject().
            #if config.auth_token and job.start_process:
            #    x = backend.get_object(object_type="token",
            #                    uuid=config.auth_token.uuid)
            #    if x != config.auth_token:
            #        log_msg  = _("Reloading modified auth token.", log=True)[1]
            #        self.logger.debug(log_msg)
            #        config.auth_token = x
            #    x = backend.get_object(object_type="user",
            #                    uuid=config.auth_user.uuid)
            #    if x != config.auth_user:
            #        log_msg = _("Reloading modified auth user.", log=True)[1]
            #        self.logger.debug(log_msg)
            #        config.auth_user = x

        return job_status, job_response

    def get_default_unit(self, object_type):
        object_unit = None
        if config.auth_user:
            result = config.auth_user.get_policies(policy_type="defaultunits",
                                                    ignore_hooks=True,
                                                    return_type="instance")
            if result:
                default_units_policy = result[0]
                try:
                    object_unit = default_units_policy.get_default_unit(object_type)
                except NoUnitFound:
                    pass
        if not object_unit:
            object_unit = config.get_default_unit(object_type)
        return object_unit

    def add_object(self, object_type, object_name,
        unit=None, callback=default_callback,
        force=False, **kwargs):
        """ Add one object of a mass object add. Returns whether it was
        added, and why not: (True, None) or (False, <error>). The error
        is sent through the callback as well. """

        proctitle = setproctitle.getproctitle()
        proctitle = f"{proctitle}: Mass object add {object_type}: {object_name}"
        setproctitle.setproctitle(proctitle)

        # Get logger.
        logger = config.logger
        # Suppress normal messages.
        callback.only_errors = True
        # Class getter for new object.
        class_getter, \
        getter_args = backend.get_class_getter(object_type)
        # Instantiate class.
        try:
            oc = class_getter()
        except Exception as e:
            log_msg = _("Error loading object class: {type}: {error}", log=True)[1]
            log_msg = log_msg.format(type=object_type, error=e)
            logger.warning(log_msg)
            msg = _("Error loading object class.")
            callback.error(msg)
            return False, msg
        try:
            o = oc(path=None,
                    name=object_name,
                    unit=unit,
                    realm=config.realm,
                    site=config.site,
                    template=False)
        except Exception as e:
            log_msg = _("Error loading object: {name}: {error}", log=True)[1]
            log_msg = log_msg.format(name=object_name, error=e)
            logger.warning(log_msg)
            msg = _("Error loading object.")
            callback.error(msg)
            return False, msg
        # Add object.
        try:
            add_result = o.add(force=force, callback=callback, **kwargs)
        except Exception as e:
            msg, log_msg = _("Failed to add object: {name}: {error}", log=True)
            log_msg = log_msg.format(name=object_name, error=e)
            logger.warning(log_msg)
            msg = msg.format(name=object_name, error=e)
            callback.error(msg)
            return False, msg
        finally:
            callback.only_errors = False
            multiprocessing.cleanup()
        if add_result:
            callback.write_modified_objects()
            return True, None
        msg, log_msg = _("Error adding object: {name} (See previous errors)", log=True)
        log_msg = log_msg.format(name=object_name)
        logger.warning(log_msg)
        msg = msg.format(name=object_name)
        callback.error(msg)
        return False, msg

    def mass_object_add(self, csv_data, procs=None, verify_csv=False,
        wait_for_cluster_writes=False, callback=default_callback, **kwargs):
        """ Handle mass object add. """
        # The whole run, with checking the file and getting the IDs.
        run_start_time = time.time()
        org_termin_signal_handler = signal.getsignal(signal.SIGTERM)
        org_int_signal_handler = signal.getsignal(signal.SIGINT)
        def signal_handler(_signal, frame):
            """ Handle signals.

            Tell each worker to stop via the None sentinel, give them
            up to 10 s to drain whatever object they're currently
            adding, then SIGTERM stragglers and wait again. """
            workers = list(self.mass_add_workers)
            for w in workers:
                while w.is_alive():
                    w.terminate()
                    w.join(timeout=1)
            # Update data revision.
            config.update_data_revision()
            if _signal == 15:
                if org_termin_signal_handler:
                    return org_termin_signal_handler(_signal, frame)
            if _signal == 2:
                if org_int_signal_handler:
                    return org_int_signal_handler(_signal, frame)
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)

        if procs is None:
            procs = int(os.cpu_count() / 2)
        # A number of at least one: 0 started no worker and every line
        # was "lost", a word ended in a TypeError.
        try:
            procs = int(procs)
        except (TypeError, ValueError):
            msg = _("--procs needs a number: {procs}")
            msg = msg.format(procs=procs)
            return callback.error(msg)
        procs = max(1, min(procs, os.cpu_count()))

        def parse_csv_entry(csv_entry):
            object_type = csv_entry[0]
            # The columns a line of each type has. A short line ended in
            # "list index out of range". The ldif_attributes of a role
            # were taken and dropped: Role.add() has nothing to put them
            # in, so the column is refused.
            #
            # Empty columns at the end are cut off: a spreadsheet writes
            # every line as wide as the widest one, and
            # create_mass_user_add.py ends a group with ";;" and a role
            # with ";;;". A column past the end with something in it is
            # still refused.
            if object_type in MASS_ADD_COLUMNS:
                columns = MASS_ADD_COLUMNS[object_type]
                if len(csv_entry) > columns:
                    extra = csv_entry[columns:]
                    if object_type == "role" and extra[0] \
                    and not any(extra[1:]):
                        msg = _("A role takes no ldif_attributes.")
                        raise OTPmeException(msg)
                    if not any(extra):
                        csv_entry = csv_entry[:columns]
                if len(csv_entry) != columns:
                    msg = _("{type} needs {columns} columns, got {count}")
                    msg = msg.format(type=object_type, columns=columns,
                                    count=len(csv_entry))
                    raise OTPmeException(msg)
            if object_type == "user":
                name = csv_entry[1]
                unit = csv_entry[2]
                group = csv_entry[3]
                groups = csv_entry[4]
                if groups:
                    groups = groups.split(",")
                default_role = csv_entry[5]
                roles = csv_entry[6]
                if roles:
                    roles = roles.split(",")
                default_token_type = csv_entry[7]
                default_token_password = csv_entry[8]
                ldif_attributes = csv_entry[9]
                if not name:
                    msg = _("Cannot add user without name")
                    raise OTPmeException(msg)
                method_kwargs = {}
                if unit:
                    method_kwargs['unit'] = unit
                if group:
                    method_kwargs['group'] = group
                if groups:
                    method_kwargs['groups'] = groups
                if default_role:
                    method_kwargs['default_role'] = default_role
                if roles:
                    method_kwargs['default_roles'] = roles
                if default_token_type:
                    method_kwargs['default_token_type'] = default_token_type
                if default_token_password:
                    method_kwargs['password'] = default_token_password
                if ldif_attributes:
                    method_kwargs['ldif_attributes'] = ldif_attributes.split(",")

            elif object_type == "group":
                name = csv_entry[1]
                unit = csv_entry[2]
                ldif_attributes = csv_entry[3]
                if not name:
                    msg = _("Cannot add group without name")
                    raise OTPmeException(msg)
                method_kwargs = {}
                if unit:
                    method_kwargs['unit'] = unit
                if ldif_attributes:
                    method_kwargs['ldif_attributes'] = ldif_attributes.split(",")

            elif object_type == "role":
                name = csv_entry[1]
                unit = csv_entry[2]
                groups = csv_entry[3]
                roles = csv_entry[4]
                if groups:
                    groups = groups.split(",")
                if roles:
                    roles = roles.split(",")
                if not name:
                    msg = _("Cannot add role without name")
                    raise OTPmeException(msg)
                method_kwargs = {}
                if unit:
                    method_kwargs['unit'] = unit
                if groups:
                    method_kwargs['groups'] = groups
                if roles:
                    method_kwargs['roles'] = roles
            else:
                msg = _("Unsupported object type: {type}")
                msg = msg.format(type=object_type)
                raise OTPmeException(msg)
            return object_type, name, unit, method_kwargs

        msg = _("Verifying CSV data...")
        callback.send(msg)

        all_users = backend.search(object_type="user",
                                attribute="name",
                                value="*",
                                return_type="name")
        all_groups = backend.search(object_type="group",
                                attribute="name",
                                value="*",
                                return_type="name")
        all_roles= backend.search(object_type="role",
                                attribute="name",
                                value="*",
                                return_type="name")
        # What was not added, and why: said as it happens, and all of it
        # again at the end, so a run of thousands of lines does not need
        # its output read back to find the few that failed.
        failures = []
        def fail(msg):
            failures.append(msg)
            callback.error(msg)

        def get_idrange_policy(object_unit, attribute):
            """ The IDRange policy that numbers <attribute> of a new user
            or group in <object_unit>: the one of the unit if it has a
            range for it, else of the site. """
            try:
                return id_range_cache[(object_unit, attribute)]
            except KeyError:
                pass
            unit = get_unit(object_unit)
            site = backend.get_object(object_type="site", uuid=config.site_uuid)
            # The realm was asked after the site and cannot be: it
            # carries no policy but auth on action (see
            # Realm.add_policy()).
            policy = get_policy_for(attribute, unit=unit, site=site)
            if not policy:
                msg = _("No IDRange policy with a range for {attribute} found for unit: {unit}")
                msg = msg.format(attribute=attribute, unit=object_unit)
                raise OTPmeException(msg)
            id_range_cache[(object_unit, attribute)] = policy
            return policy

        def get_unit(object_unit):
            """ The unit an object goes into. Asked before anything is
            asked of it: an unknown one ended the whole run in an
            AttributeError. """
            try:
                return unit_cache[object_unit]
            except KeyError:
                pass
            unit_oid = oid.get(object_type="unit",
                                rel_path=object_unit,
                                realm=config.realm,
                                site=config.site)
            unit = backend.get_object(unit_oid)
            if not unit:
                msg = _("Unknown unit: {unit}")
                msg = msg.format(unit=object_unit)
                raise OTPmeException(msg)
            unit_cache[object_unit] = unit
            return unit

        existing = {
                'user'  : set(all_users),
                'group' : set(all_groups),
                'role'  : set(all_roles),
                }
        in_csv = {'user': set(), 'group': set(), 'role': set()}
        line = 0
        objects_to_add = []
        id_range_cache = {}
        unit_cache = {}
        # Per IDRange policy: how many users and groups need a number.
        # Policies compare by OID, so two units that fall back to the
        # site count together.
        policy_object_count = {}
        for entry in csv_data:
            line += 1
            if not entry:
                continue
            try:
                object_type, \
                object_name, \
                object_unit, \
                method_kwargs = parse_csv_entry(entry)
            except Exception as e:
                msg = _("Line {line}: {error}")
                msg = msg.format(line=line, error=e)
                fail(msg)
                continue
            # Check if object exists, or comes twice in the file.
            if object_name in existing[object_type]:
                msg = _("Line {line}: {type} already exists: {name}")
                msg = msg.format(line=line, type=object_type, name=object_name)
                fail(msg)
                continue
            if object_name in in_csv[object_type]:
                msg = _("Line {line}: {type} {name} is in the file twice")
                msg = msg.format(line=line, type=object_type, name=object_name)
                fail(msg)
                continue
            in_csv[object_type].add(object_name)

            # The default unit, said to the object as well: the number
            # came out of the IDRange of this unit while the object went
            # into the default unit of the config, which need not be the
            # same.
            if not object_unit:
                object_unit = self.get_default_unit(object_type)
                method_kwargs['unit'] = object_unit
            try:
                get_unit(object_unit)
            except OTPmeException as e:
                msg = _("Line {line}: {error}")
                msg = msg.format(line=line, error=e)
                fail(msg)
                continue

            # A user or a group without its number gets one out of the
            # IDRange of its unit or site, see below.
            idrange_policy = None
            id_attribute = {'user': "uidNumber", 'group': "gidNumber"}.get(object_type)
            ldif_attributes = method_kwargs.get('ldif_attributes', [])
            if id_attribute and not any(x.startswith(f"{id_attribute}=")
                                        for x in ldif_attributes):
                try:
                    idrange_policy = get_idrange_policy(object_unit, id_attribute)
                except OTPmeException as e:
                    msg = _("Line {line}: {error}")
                    msg = msg.format(line=line, error=e)
                    fail(msg)
                    continue
                object_counters = policy_object_count.setdefault(idrange_policy,
                                                            {'user': 0, 'group': 0})
                object_counters[object_type] += 1
            objects_to_add.append((object_type, object_name, object_unit, method_kwargs, idrange_policy))

        if verify_csv:
            return mass_add_summary(len(objects_to_add), failures,
                                    verify_only=True, callback=callback)

        msg = _("Selecting object IDs...")
        callback.send(msg)

        ldif_ids = {}
        for idrange_policy in policy_object_count:
            try:
                user_count = policy_object_count[idrange_policy]['user']
            except KeyError:
                user_count = 0
            try:
                group_count = policy_object_count[idrange_policy]['group']
            except KeyError:
                group_count = 0
            # Get new free ID.
            lock_caller = "mass_object_add"
            idrange_policy.acquire_lock(lock_caller=lock_caller,
                                        write=True,
                                        full=True,
                                        callback=callback)
            uidnumbers = []
            gidnumbers = []
            callback.only_errors = True
            try:
                if user_count:
                    try:
                        uidnumbers = idrange_policy.get_free_ids(object_type="user",
                                                                attribute="uidNumber",
                                                                count=user_count,
                                                                callback=callback)
                    except OTPmeException as e:
                        msg = _("Failed to get uidNumbers: {error}")
                        msg = msg.format(error=e)
                        return callback.error(msg)
                if group_count:
                    try:
                        gidnumbers = idrange_policy.get_free_ids(object_type="group",
                                                                attribute="gidNumber",
                                                                count=group_count,
                                                                callback=callback)
                    except OTPmeException as e:
                        msg = _("Failed to get gidNumbers: {error}")
                        msg = msg.format(error=e)
                        return callback.error(msg)
            finally:
                callback.only_errors = False
                idrange_policy.release_lock(lock_caller=lock_caller)
            ldif_ids[idrange_policy] = {}
            ldif_ids[idrange_policy]['user'] = uidnumbers
            ldif_ids[idrange_policy]['group'] = gidnumbers

        def build_add_message(object_type, object_name, start_time, counter,
            objects_remaining):
            now = time.time()
            used_time = int(now - start_time)
            per_object_time = used_time / counter
            est_time = now + (per_object_time * objects_remaining)
            duration = est_time - now
            duration = units.int2time(duration, time_unit="s", exact_only=False)
            duration = ":".join(duration)
            est_time = datetime.datetime.fromtimestamp(est_time)
            est_time = est_time.strftime('%H:%M:%S')
            msg = _("Added {type} {name} ({counter}/{total}) ({time:.2f}): (eta: {eta} ({duration}))")
            msg = msg.format(type=object_type, name=object_name, counter=counter, total=objects_count, time=per_object_time, eta=est_time, duration=duration)
            return msg

        msg = _("Processing objects...")
        callback.send(msg)

        # Bake the per-object idrange-derived uidNumber/gidNumber into
        # method_kwargs in CSV order so workers don't have to share the
        # ldif_ids pop()-state. Skipped entries (those that fail to get
        # an ID) are reported and dropped from the work plan.
        force = kwargs.get('force', False)
        work_plan = []
        for x in objects_to_add:
            object_type, object_name, unit, method_kwargs, idrange_policy = x
            if object_type in ("user", "group") and idrange_policy:
                attr = "uidNumber" if object_type == "user" else "gidNumber"
                ldif_attributes = method_kwargs.get('ldif_attributes', [])
                if not any(e.startswith(f"{attr}=") for e in ldif_attributes):
                    try:
                        ids_pool = ldif_ids[idrange_policy][object_type]
                        new_id = ids_pool.pop(0)
                    except (KeyError, IndexError):
                        msg = _("Unable to get {attr} for {type}: {name}")
                        msg = msg.format(attr=attr, type=object_type, name=object_name)
                        fail(msg)
                        continue
                    ldif_attributes = list(ldif_attributes) + [f'{attr}={new_id}']
                    method_kwargs['ldif_attributes'] = ldif_attributes
            work_plan.append((object_type, object_name, method_kwargs))
        # After the numbers are handed out: they stay in the order of the file.
        work_plan = interleave_by_group(work_plan)

        objects_count = len(work_plan)
        objects_add_counter = 0
        # Every result, failed ones included. The waiting below counted
        # only the objects that were added, and one that failed kept it
        # waiting for a result that had come long ago.
        objects_done_counter = 0
        start_time = time.time()

        if objects_count == 0:
            return mass_add_summary(0, failures, callback=callback)

        # Spawn worker pool exactly once. Workers loop on
        # work_queue.recv() and exit on a {"stop": True} sentinel.
        # The shared callback object is fork-copied into each
        # worker.
        #
        # We use OTPme's MessageQueue (POSIX IPC mqueue, kernel-
        # managed). No Python feeder thread, no manager process,
        # signal-aware recv (raises ExitOnSignal on EINTR). Switched
        # from SyncManager().Queue() because that caused unbounded
        # worker RSS growth — likely glibc heap fragmentation from
        # the many small allocations per RPC roundtrip.
        #
        # POSIX mqueue messages are JSON, capped at 8KB and a 10-
        # message buffer by default. Items here are small dicts
        # (object_type/name + primitive method_kwargs) so they fit
        # well within those limits.
        from otpme.lib import stuff as _stuff_mod
        from otpme.lib.multiprocessing import MessageQueue
        queue_id = _stuff_mod.gen_uuid()
        self.mass_add_work_queue = MessageQueue(name="mass_add_work",
                                                identifier=queue_id)
        self.mass_add_result_queue = MessageQueue(name="mass_add_result",
                                                identifier=queue_id)
        self.mass_add_workers = []
        pushed = 0
        for i in range(procs):
            w = multiprocessing.start_process(
                                name=f"mass_add_worker_{i}",
                                target=self._mass_add_worker_loop,
                hard_exit=True,
                                target_args=(self.mass_add_work_queue,
                                            self.mass_add_result_queue,
                                            force, callback,
                                            wait_for_cluster_writes),
                                daemon=True,
                                start=True)
            self.mass_add_workers.append(w)

        def _drain_results(timeout=0):
            """Pull as many completed results as available; stream
            progress messages back through the callback."""
            nonlocal objects_add_counter
            nonlocal objects_done_counter
            drained = 0
            while True:
                # First call uses the requested timeout; subsequent
                # calls use timeout=0 (non-blocking) to drain the
                # rest of the queue without blocking.
                t = timeout if drained == 0 else 0
                try:
                    msg_in = self.mass_add_result_queue.recv(timeout=t)
                except TimeoutReached:
                    break
                except (QueueClosed, ExitOnSignal):
                    break
                if msg_in is None:
                    break
                drained += 1
                objects_done_counter += 1
                # Type and name as the worker got them. It used to send
                # "<type>|<realm>/<site>/<name>", read back here as an
                # OID: that is none for a user or a group, whose OID has
                # the unit after the site (or no site at all), and the
                # first result ended the whole job in "Invalid OID".
                object_type = msg_in.get("type")
                object_name = msg_in.get("name")
                ok = msg_in.get("ok", False)
                err = msg_in.get("err")
                if ok:
                    objects_add_counter += 1
                    remaining = objects_count - objects_done_counter
                    callback.send(build_add_message(object_type,
                                                object_name,
                                                start_time,
                                                objects_done_counter,
                                                remaining))
                else:
                    if object_type and object_name:
                        msg = _("Error adding {type} {name}: {error}")
                        msg = msg.format(type=object_type,
                                        name=object_name, error=err)
                    else:
                        msg = _("Error in mass-add worker: {error}")
                        msg = msg.format(error=err)
                    # Into the summary, and said now only where the
                    # worker did not say it already.
                    if msg_in.get("said"):
                        failures.append(msg)
                    else:
                        fail(msg)
            return drained

        def _wait_until_drained(target_pushed):
            """Block until objects_add_counter has caught up to
            target_pushed, OR every worker has exited (in which case
            no further results will ever arrive — bail out and
            report the lost items)."""
            nonlocal last_keepalive
            while objects_done_counter < target_pushed:
                drained = _drain_results(timeout=0.5)
                if drained == 0:
                    # Quiet result queue — verify at least one
                    # worker is still alive and able to produce more.
                    alive = sum(1 for w in self.mass_add_workers
                                if w.is_alive())
                    if alive == 0:
                        # One last opportunistic drain in case a
                        # final result arrived between the check and
                        # the worker's exit.
                        _drain_results(timeout=0)
                        lost = target_pushed - objects_done_counter
                        if lost > 0:
                            msg = _("Lost {n} mass-add item(s): all workers exited unexpectedly.")
                            msg = msg.format(n=lost)
                            fail(msg)
                        return False
                if time.time() - last_keepalive >= 1:
                    last_keepalive = time.time()
                    callback.keepalive()
                if callback.stop_job:
                    return False
            return True

        # Push items in CSV order, holding a barrier whenever the
        # object_type changes — same behaviour as the original code,
        # which guaranteed e.g. all users finish before any groups
        # start so that group-references-from-users (or vice versa)
        # always see the dependency in place.
        prev_object_type = None
        last_keepalive = time.time()
        try:
            for object_type, object_name, method_kwargs in work_plan:
                if prev_object_type is not None and object_type != prev_object_type:
                    if not _wait_until_drained(pushed):
                        break
                if callback.stop_job:
                    break
                prev_object_type = object_type
                self.mass_add_work_queue.send({
                                            "type": object_type,
                                            "name": object_name,
                                            "kwargs": method_kwargs,
                                        }, timeout=60)
                pushed += 1
                # Opportunistically drain so the result queue doesn't
                # grow without bound.
                _drain_results(timeout=0)
                if time.time() - last_keepalive >= 1:
                    last_keepalive = time.time()
                    callback.keepalive()

            # All work queued — wait for the rest to finish.
            _wait_until_drained(pushed)
        finally:
            # Send stop sentinels and wait for workers to exit.
            # NB: don't name the loop var '_' — that would shadow the
            # gettext _() global throughout mass_object_add and turn
            # the earlier `_("Verifying CSV data...")` etc. into an
            # UnboundLocalError.
            if self.mass_add_work_queue is not None:
                for _w in self.mass_add_workers:
                    try:
                        self.mass_add_work_queue.send({"stop": True},
                                                    timeout=5)
                    except Exception:
                        pass
            for w in self.mass_add_workers:
                w.join(timeout=10)
                if w.is_alive():
                    w.terminate()
                    w.join(timeout=5)
            # Close + unlink the kernel queues.
            for q in (self.mass_add_work_queue, self.mass_add_result_queue):
                if q is None:
                    continue
                try:
                    q.close()
                except Exception:
                    pass
                try:
                    q.unlink()
                except Exception:
                    pass
            self.mass_add_workers = []
            self.mass_add_work_queue = None
            self.mass_add_result_queue = None

        # Update data revision.
        config.update_data_revision()
        return mass_add_summary(objects_add_counter, failures,
                                start_time=run_start_time,
                                end_time=time.time(),
                                callback=callback)

    def _mass_add_worker_loop(self, work_queue, result_queue, force, callback,
        wait_for_cluster_writes=False):
        """ Long-lived worker: receive {"type", "name", "kwargs"}
        messages from work_queue, run self.add_object, send
        {"type", "name", "ok", "err"} on result_queue. Exits cleanly when a
        {"stop": True} sentinel is received.

        Every iteration is wrapped in a broad try/except so any
        failure (oid.get() crash, add_object exception, ...) still
        produces ONE result on the queue. Without that, the
        parent's _wait_until_drained() would otherwise hang
        waiting for a result that's never coming. """
        import gc
        from otpme.lib import cache as _cache_mod
        from otpme.lib import backend as _backend_mod

        # Not waiting for the other nodes after each object, unless asked
        # to: that was 11 % of the time of the workers. The objects stay
        # in the cluster journal until every node has them. Set here, in
        # the process of this worker and for nobody else. Only ever
        # turned off, so the option does not override a node that is
        # configured not to wait.
        if not wait_for_cluster_writes:
            config.wait_for_cluster_writes = False

        # The signal handler used to call os._exit(1), which could
        # leave shared state corrupt if it fired mid-IPC. With
        # POSIX mqueue the recv() syscall returns ExitOnSignal on
        # EINTR, so we just need a flag-setting handler and an
        # ExitOnSignal-aware loop.
        stop_flag = [False]
        def signal_handler(_signal, frame):
            """ Handle signals. """
            if config.active_transactions:
                return
            stop_flag[0] = True
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)

        # Periodic worker-local cleanup: long-lived workers accumulate
        # state in unbounded module-level dicts (instance_cache_read_times)
        # and per-process LRU caches (process_cache). Flushing these
        # every N items keeps RSS bounded.
        clean_every = 500
        processed_since_clean = 0

        try:
            while True:
                if stop_flag[0]:
                    return
                try:
                    msg_in = work_queue.recv(timeout=1)
                except TimeoutReached:
                    continue
                except (QueueClosed, ExitOnSignal):
                    return
                if msg_in is None:
                    continue
                if msg_in.get("stop"):
                    return
                object_type = msg_in.get("type")
                object_name = msg_in.get("name")
                method_kwargs = msg_in.get("kwargs", {}) or {}
                try:
                    method_kwargs = dict(method_kwargs)
                    method_kwargs['gen_qrcode'] = False
                    method_kwargs['verify_acls'] = False
                    method_kwargs['callback'] = callback
                    method_kwargs['force'] = force
                    # What add_object() says: it reports a failure by
                    # returning it, not by raising, and every object
                    # was counted as added.
                    added, error = self.add_object(object_type,
                                                object_name,
                                                **method_kwargs)
                    try:
                        # "said": add_object() sent the error itself.
                        result_queue.send({"type": object_type,
                                        "name": object_name,
                                        "ok": added, "err": error,
                                        "said": True},
                                        timeout=5)
                    except Exception:
                        pass
                except Exception as e:
                    # Best-effort: still send an error so the parent
                    # loop doesn't deadlock waiting for this item.
                    try:
                        result_queue.send({"type": object_type,
                                        "name": object_name,
                                        "ok": False, "err": str(e)},
                                        timeout=5)
                    except Exception:
                        pass
                # After every object, whatever came of it: the callback
                # is the same for all of them and holds their instances.
                callback.release_cache_locks()
                processed_since_clean += 1
                if processed_since_clean >= clean_every:
                    try:
                        _backend_mod.instance_cache_read_times.clear()
                        _cache_mod.clear(cache_type=_cache_mod.PROCESS_CACHE,
                                        keep_modified=True,
                                        quiet=True)
                    except Exception:
                        pass
                    gc.collect()
                    processed_since_clean = 0
        finally:
            multiprocessing.cleanup()

    def verify_cross_site_jwt(self, src_realm, src_site, jwt):
        _src_site = backend.get_object(object_type="site",
                                        realm=src_realm,
                                        name=src_site)
        try:
            jwt_key = RSAKey(key=_src_site._cert.public_key())
        except Exception as e:
            msg = _("Unable to get public key of site certificate: {site}: {error}")
            msg = msg.format(site=src_site, error=e)
            raise OTPmeException(msg) from e
        try:
            jwt_data = _jwt.decode(jwt=jwt,
                                key=jwt_key,
                                algorithm='RS256')
        except Exception as e:
            msg = _("Failed to decode JWT: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        return jwt_data

    def verify_move_objects(self, jwt_data, objects):
        """
            Make sure we dont get objects that where not signed by the JWT.
            This check is required to make sure we dont move objects that were
            not show to the user when executing the move command.
        """
        object_ids = jwt_data['object_ids']
        jwt_objects = {}
        for x in object_ids:
            x_oid = x[0]
            x_uuid = x[1]
            jwt_objects[x_oid] = x_uuid
        for x_oid in objects:
            x_oc = objects[x_oid]['object_config']
            x_uuid = x_oc['UUID']
            try:
                y_uuid = jwt_objects[x_oid]
            except KeyError as err:
                msg = _("Got object that was not signed by JWT: {oid}")
                msg = msg.format(oid=x_oid)
                raise OTPmeException(msg) from err
            if x_uuid == y_uuid:
                continue
            msg = _("Found object UUID missmatch: {oid}: {uuid1} <> {uuid2}")
            msg = msg.format(oid=x_oid, uuid1=x_uuid, uuid2=y_uuid)
            raise OTPmeException(msg)

    def build_move_response(self, moved_objects):
        """ Build response JWT. """
        our_site = backend.get_object(object_type="site",
                                        realm=config.realm,
                                        name=config.site)
        try:
            jwt_key = RSAKey(key=our_site.key)
        except Exception as e:
            msg = _("Unable to get public key of site certificate: {site}: {error}")
            msg = msg.format(site=our_site, error=e)
            raise OTPmeException(msg) from e
        jwt = _jwt.encode(payload=moved_objects,
                        key=jwt_key,
                        algorithm='RS256')
        return jwt

    def move_object(self, command_args):
        jwt = command_args['jwt']
        src_realm = command_args['src_realm']
        src_site = command_args['src_site']

        try:
            jwt_data = self.verify_cross_site_jwt(src_realm, src_site, jwt)
        except Exception as e:
            message, log_msg = _("JWT verification failed", log=True)
            log_msg = f"{log_msg}: {e}"
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)

        try:
            objects_enc_key = jwt_data['enc_key']
        except KeyError:
            message, log_msg = _("JWT data misses decryption key.", log=True)
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)

        # Get site cert to decrypt objects and verify response JWT.
        _dst_site = backend.get_object(object_type="site",
                                        realm=config.realm,
                                        name=config.site)
        # Decrypt encryption key with site private key.
        try:
            site_key = RSAKey(key=_dst_site.key)
        except Exception:
            message, log_msg = _("Unable to get public key of site certificate: {site}", log=True)
            message = message.format(site=_dst_site)
            log_msg = log_msg.format(site=_dst_site)
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)
        objects_enc_key = site_key.decrypt(objects_enc_key, encoding="hex")

        # Generate encryption key.
        enc_mod = config.get_encryption_module("FERNET")
        # Encrypt objects.
        objects_encrypted = command_args['objects']
        objects = json.decode(objects_encrypted,
                            encoding="base64",
                            encryption=enc_mod,
                            enc_key=objects_enc_key)

        try:
            self.verify_move_objects(jwt_data, objects)
        except Exception as e:
            message, log_msg = _("Move objects verfication failed: {error}", log=True)
            message = message.format(error=e)
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)

        # Collect usernames being moved in this set. A token has no
        # unit-level add ACL; its owning user's add:user check is the
        # authorization boundary for a cross-site move, and legitimate token
        # moves are always bundled with their user (user.cross_site_move).
        move_user_names = set()
        # Check if objects are moveable.
        for x_src_oid in objects:
            x_oc = objects[x_src_oid]['object_config']
            try:
                x_path = objects[x_src_oid]['path']
            except KeyError:
                x_path = None
            x_src_oid = oid.get(x_src_oid)
            if x_src_oid.object_type == "user":
                move_user_names.add(x_src_oid.name)
            x_uuid = x_oc['UUID']
            x_oid = backend.get_oid(x_uuid)
            if not x_oid:
                message = _("Cannot move unknown object: {oid}")
                message = message.format(oid=x_src_oid)
                status = False
                return self.build_response(status, message)
            if x_src_oid != x_oid:
                message = _("Cannot move different object: {src_oid} <> {oid}")
                message = message.format(src_oid=x_src_oid, oid=x_oid)
                status = False
                return self.build_response(status, message)
            if x_src_oid.object_type == "user":
                if not x_path:
                    message = _("Missing user path.")
                    status = False
                    return self.build_response(status, message)
        # Actually move objects.
        moved_objects = {}
        for x_src_oid in objects:
            x_oc = objects[x_src_oid]['object_config']
            x_policies = objects[x_src_oid]['policies']
            x_src_oid = oid.get(x_src_oid)
            if x_src_oid.object_type == "user":
                try:
                    x_path = objects[x_src_oid]['path']
                except KeyError:
                    message = _("Missing user path.")
                    status = False
                    return self.build_response(status, message)
                path_data = oid.resolve_path(object_path=x_path,
                                            object_type="unit")
                unit_rel_path = path_data['rel_path']
                result = backend.search(object_type="unit",
                                        attribute="rel_path",
                                        value=unit_rel_path,
                                        return_type="instance",
                                        realm=config.realm,
                                        site=config.site)
                if not result:
                    message = _("Unknown unit: {path}")
                    message = message.format(path=unit_rel_path)
                    status = False
                    return self.build_response(status, message)
                dst_unit = result[0]
                if not dst_unit.verify_acl("add:user"):
                    message = denied_msg(dst_unit, "add:user")
                    status = False
                    return self.build_response(status, message)
                try:
                    backend.delete_object(x_src_oid, cluster=True)
                except UnknownObject:
                    pass
                except Exception as e:
                    message = _("Failed to delete object: {oid}: {error}")
                    message = message.format(oid=x_src_oid, error=e)
                    status = False
                    return self.build_response(status, message)
                try:
                    move_object = backend.get_instance_from_oid(x_src_oid, x_oc)
                except Exception as e:
                    message = _("Failed to load object: {oid}: {error}")
                    message = message.format(oid=x_src_oid, error=e)
                    status = False
                    return self.build_response(status, message)
                x_dst_oid = f"{x_src_oid.object_type}|{config.realm}/{config.site}/{unit_rel_path}/{x_src_oid.name}"
                x_dst_oid = oid.get(x_dst_oid)
                move_object.realm = config.realm
                move_object.site = config.site
                move_object.realm_uuid = config.realm_uuid
                move_object.site_uuid = config.site_uuid
                move_object.set_oid(new_oid=x_dst_oid)
                move_object.unit_uuid = dst_unit.uuid
                move_object.set_unit()
                move_object.update_after_move()
                move_object.update_extensions("site_move")
                for policy_name in x_policies:
                    policy_oid = f"policy|{config.realm}/{config.site}/{policy_name}"
                    policy_oid = oid.get(policy_oid)
                    if not backend.object_exists(policy_oid):
                        continue
                    policy = backend.get_object(object_id=policy_oid)
                    move_object.add_policy(policy_name,
                                        force=True,
                                        verify_acls=False,
                                        check_permissions=not policy.admin_only)
                move_object._write()
                moved_objects[x_src_oid.full_oid] = {}
                moved_objects[x_src_oid.full_oid]['uuid'] = move_object.uuid
                moved_objects[x_src_oid.full_oid]['dst'] = move_object.oid.full_oid
            elif x_src_oid.object_type == "token":
                # Unlike the user/group branches this branch has no
                # destination ACL check. Tokens are user-owned with no
                # unit-level add:token ACL, so refuse to relocate a token
                # unless its owning user is moved in the same set (whose
                # add:user check gates the bundle). This prevents a
                # standalone token move/overwrite without that gate.
                if x_src_oid.user not in move_user_names:
                    message = _("Cannot move token without its owner: {oid}")
                    message = message.format(oid=x_src_oid)
                    status = False
                    return self.build_response(status, message)
                try:
                    backend.delete_object(x_src_oid, cluster=True)
                except UnknownObject:
                    pass
                except Exception as e:
                    message = _("Failed to delete object: {oid}: {error}")
                    message = message.format(oid=x_src_oid, error=e)
                    status = False
                    return self.build_response(status, message)
                try:
                    move_object = backend.get_instance_from_oid(x_src_oid, x_oc)
                except Exception as e:
                    message = _("Failed to load object: {oid}: {error}")
                    message = message.format(oid=x_src_oid, error=e)
                    status = False
                    return self.build_response(status, message)
                x_dst_oid = f"{x_src_oid.object_type}|{config.realm}/{config.site}/{x_src_oid.user}/{x_src_oid.name}"
                x_dst_oid = oid.get(x_dst_oid)
                move_object.realm = config.realm
                move_object.site = config.site
                move_object.realm_uuid = config.realm_uuid
                move_object.site_uuid = config.site_uuid
                move_object.set_oid(new_oid=x_dst_oid)
                move_object.update_extensions("site_move")
                for policy_name in x_policies:
                    policy_oid = f"policy|{config.realm}/{config.site}/{policy_name}"
                    policy_oid = oid.get(policy_oid)
                    if not backend.object_exists(policy_oid):
                        continue
                    policy = backend.get_object(object_id=policy_oid)
                    move_object.add_policy(policy_name,
                                        force=True,
                                        verify_acls=False,
                                        check_permissions=not policy.admin_only)
                move_object._write()
                moved_objects[x_src_oid.full_oid] = {}
                moved_objects[x_src_oid.full_oid]['uuid'] = move_object.uuid
                moved_objects[x_src_oid.full_oid]['dst'] = move_object.oid.full_oid
            elif x_src_oid.object_type == "group":
                try:
                    x_path = objects[x_src_oid]['path']
                except KeyError:
                    message = _("Missing group path.")
                    status = False
                    return self.build_response(status, message)
                path_data = oid.resolve_path(object_path=x_path,
                                            object_type="unit")
                unit_rel_path = path_data['rel_path']
                result = backend.search(object_type="unit",
                                        attribute="rel_path",
                                        value=unit_rel_path,
                                        return_type="instance",
                                        realm=config.realm,
                                        site=config.site)
                if not result:
                    message = _("Unknown unit: {path}")
                    message = message.format(path=unit_rel_path)
                    status = False
                    return self.build_response(status, message)
                dst_unit = result[0]
                if not dst_unit.verify_acl("add:group"):
                    message = denied_msg(dst_unit, "add:group")
                    status = False
                    return self.build_response(status, message)
                try:
                    backend.delete_object(x_src_oid, cluster=True)
                except UnknownObject:
                    pass
                except Exception as e:
                    message = _("Failed to delete object: {oid}: {error}")
                    message = message.format(oid=x_src_oid, error=e)
                    status = False
                    return self.build_response(status, message)
                try:
                    move_object = backend.get_instance_from_oid(x_src_oid, x_oc)
                except Exception as e:
                    message = _("Failed to load object: {oid}: {error}")
                    message = message.format(oid=x_src_oid, error=e)
                    status = False
                    return self.build_response(status, message)
                x_dst_oid = f"{x_src_oid.object_type}|{config.realm}/{config.site}/{unit_rel_path}/{x_src_oid.name}"
                x_dst_oid = oid.get(x_dst_oid)
                move_object.realm = config.realm
                move_object.site = config.site
                move_object.realm_uuid = config.realm_uuid
                move_object.site_uuid = config.site_uuid
                move_object.set_oid(new_oid=x_dst_oid)
                move_object.unit_uuid = dst_unit.uuid
                move_object.set_unit()
                move_object.update_after_move()
                move_object.update_extensions("site_move")
                for policy_name in x_policies:
                    policy_oid = f"policy|{config.realm}/{config.site}/{policy_name}"
                    policy_oid = oid.get(policy_oid)
                    if not backend.object_exists(policy_oid):
                        continue
                    policy = backend.get_object(object_id=policy_oid)
                    move_object.add_policy(policy_name,
                                        force=True,
                                        verify_acls=False,
                                        check_permissions=not policy.admin_only)
                move_object._write()
                moved_objects[x_src_oid.full_oid] = {}
                moved_objects[x_src_oid.full_oid]['uuid'] = move_object.uuid
                moved_objects[x_src_oid.full_oid]['dst'] = move_object.oid.full_oid
            else:
                message = _("Unknown object type to move: {type}")
                message = message.format(type=x_src_oid.object_type)
                status = False
                return self.build_response(status, message)

        move_response = self.build_move_response(moved_objects)

        return self.build_response(True, move_response)

    def change_user_default_group(self, command_args):
        jwt = command_args['jwt']
        src_realm = command_args['src_realm']
        src_site = command_args['src_site']

        try:
            jwt_data = self.verify_cross_site_jwt(src_realm, src_site, jwt)
        except Exception as e:
            message, log_msg = _("JWT verification failed", log=True)
            log_msg = f"{log_msg}: {e}"
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)

        try:
            action = jwt_data['action']
        except KeyError:
            message, log_msg = _("JWT data misses group action.", log=True)
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)

        try:
            user_name = jwt_data['user_name']
        except KeyError:
            message, log_msg = _("JWT data misses user name.", log=True)
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)

        try:
            user_uuid = jwt_data['user_uuid']
        except KeyError:
            message, log_msg = _("JWT data misses user UUID.", log=True)
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)

        result = backend.search(object_type="user",
                                attribute="name",
                                value=user_name,
                                realm=src_realm,
                                site=src_site,
                                return_type="instance")
        if not result:
            message, log_msg = _("Unknown user: {name}", log=True)
            message = message.format(name=user_name)
            log_msg = log_msg.format(name=user_name)
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)

        _user = result[0]
        if _user.uuid != user_uuid:
            message = _("Got user {name} with wrong UUID: {uuid}: {expected}")
            message = message.format(name=_user.name, uuid=_user.uuid, expected=user_uuid)
            status = False
            return self.build_response(status, message)

        if _user.site != src_site:
            message = _("Got user {name} from wrong site: {site}")
            message = message.format(name=_user.name, site=_user.site)
            status = False
            return self.build_response(status, message)

        if _user.site == config.site:
            message = _("Got user {name} from own site: {site}")
            message = message.format(name=_user.name, site=_user.site)
            status = False
            return self.build_response(status, message)

        try:
            old_group_name = jwt_data['old_group_name']
        except KeyError:
            message, log_msg = _("JWT data misses old group name.", log=True)
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)

        try:
            old_group_uuid = jwt_data['old_group_uuid']
        except KeyError:
            message, log_msg = _("JWT data misses old group UUID.", log=True)
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)

        try:
            new_group_name = jwt_data['new_group_name']
        except KeyError:
            message, log_msg = _("JWT data misses new group name.", log=True)
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)

        try:
            new_group_uuid = jwt_data['new_group_uuid']
        except KeyError:
            message, log_msg = _("JWT data misses new group UUID.", log=True)
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)

        old_group = None
        if old_group_name:
            result = backend.search(object_type="group",
                                    attribute="name",
                                    value=old_group_name,
                                    realm=config.realm,
                                    site=config.site,
                                    return_type="instance")
            if not result:
                message, log_msg = _("Unknown group: {name}", log=True)
                message = message.format(name=old_group_name)
                log_msg = log_msg.format(name=old_group_name)
                self.logger.warning(log_msg)
                status = False
                return self.build_response(status, message)

            old_group = result[0]
            if old_group.uuid != old_group_uuid:
                message = _("Got group {name} with wrong UUID: {uuid}: {expected}")
                message = message.format(name=old_group.name, uuid=old_group.uuid, expected=old_group_uuid)
                status = False
                return self.build_response(status, message)

            if old_group.site != config.site:
                message = _("Got group {name} from wrong site: {site}")
                message = message.format(name=old_group.name, site=old_group.site)
                status = False
                return self.build_response(status, message)

        new_group = None
        if new_group_name:
            result = backend.search(object_type="group",
                                    attribute="name",
                                    value=new_group_name,
                                    realm=config.realm,
                                    site=config.site,
                                    return_type="instance")
            if not result:
                message, log_msg = _("Unknown group: {name}", log=True)
                message = message.format(name=new_group_name)
                log_msg = log_msg.format(name=new_group_name)
                self.logger.warning(log_msg)
                status = False
                return self.build_response(status, message)

            new_group = result[0]
            if new_group.uuid != new_group_uuid:
                message = _("Got group {name} with wrong UUID: {uuid}: {expected}")
                message = message.format(name=new_group.name, uuid=new_group.uuid, expected=new_group_uuid)
                status = False
                return self.build_response(status, message)

            if new_group.site != config.site:
                message = _("Got group {name} from wrong site: {site}")
                message = message.format(name=new_group.name, site=new_group.site)
                status = False
                return self.build_response(status, message)

        if action == "add":
            status = False
            try:
                status = new_group.add_default_group_user(user_uuid=user_uuid,
                                                        callback=default_callback)
            except Exception as e:
                message, log_msg = _("Failed to add default group user: {error}", log=True)
                message = message.format(error=e)
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                return self.build_response(status, message)
            if status:
                message = _("Added default group user.")
            else:
                message = default_callback.job.return_value
        elif action == "remove":
            status = False
            try:
                status = old_group.remove_default_group_user(user_uuid=user_uuid,
                                                            callback=default_callback)
            except Exception as e:
                message, log_msg = _("Failed to remove default group user: {error}", log=True)
                message = message.format(error=e)
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                return self.build_response(status, message)
            if status:
                message = _("Removed default group user.")
            else:
                message = default_callback.job.return_value
        elif action == "change":
            status = False
            message = _("Users default group changed.")
            # Remove user from old group.
            try:
                status = old_group.remove_default_group_user(user_uuid=user_uuid,
                                                            callback=default_callback)
            except Exception as e:
                message, log_msg = _("Failed to remove default group user: {error}", log=True)
                message = message.format(error=e)
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                return self.build_response(status, message)
            if status:
                # Add user to new group.
                try:
                    status = new_group.add_default_group_user(user_uuid=user_uuid,
                                                            callback=default_callback)
                except Exception as e:
                    message, log_msg = _("Failed to add default group user: {error}", log=True)
                    message = message.format(error=e)
                    log_msg = log_msg.format(error=e)
                    self.logger.warning(log_msg)
                    return self.build_response(status, message)
                if not status:
                    message = _("Failed to set users default group.")
            else:
                message = _("Failed to unset users default group.")

        if not status:
            return self.build_response(status, message)

        # Build JWT response.
        our_site = backend.get_object(object_type="site",
                                        realm=config.realm,
                                        name=config.site)
        try:
            jwt_key = RSAKey(key=our_site.key)
        except Exception as e:
            msg = _("Unable to get public key of site certificate: {site}: {error}")
            msg = msg.format(site=our_site, error=e)
            raise OTPmeException(msg) from e

        jwt = _jwt.encode(payload=jwt_data,
                        key=jwt_key,
                        algorithm='RS256')

        return self.build_response(True, jwt)

    def handle_job_commands(self, job_command, command_args):
        """ Handle 'backend' commands. """
        status = False
        response = ""

        valid_backend_commands = [
                                    "add",
                                    "show",
                                    "list",
                                    "del",
                                ]

        if len(job_command) < 2:
            status = False
            message = _("Missing job sub command: {command}")
            message = message.format(command=job_command)
            return self.build_response(status, message)

        # Check if we got a valid command
        if not job_command in valid_backend_commands:
            status = False
            message = _("Unknown command: {command}")
            message = message.format(command=job_command)
            return self.build_response(status, message)

        if job_command == "add":
            object_data = command_args['object_data']
            jwt = object_data['jwt']
            src_realm = object_data['src_realm']
            src_site = object_data['src_site']
            try:
                jwt_data = self.verify_cross_site_jwt(src_realm, src_site, jwt)
            except Exception as e:
                message, log_msg = _("JWT verification failed", log=True)
                log_msg = f"{log_msg}: {e}"
                self.logger.warning(log_msg)
                status = False
                return self.build_response(status, message)
            # Get job data.
            try:
                job_data = jwt_data['job_data']
            except KeyError:
                message, log_msg = _("JWT misses job data.", log=True)
                self.logger.warning(log_msg)
                status = False
                return self.build_response(status, message)
            # Get job name.
            try:
                job_name = job_data['job_name']
            except KeyError:
                message, log_msg = _("Job data misses job name.", log=True)
                self.logger.warning(log_msg)
                status = False
                return self.build_response(status, message)
            # Create job.
            try:
                tree_job = OTPmeTreeJob(realm=config.realm,
                                        site=config.site,
                                        src_realm=src_realm,
                                        src_site=src_site,
                                        job_name=job_name,
                                        job_data=job_data)
            except Exception as e:
                status = False
                message, log_msg = _("Job error: {error}", log=True)
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                message = message.format(error=e)
                return self.build_response(status, message)
            # Run job check.
            try:
                tree_job.commit(check_only=True)
            except Exception as e:
                status = False
                message, log_msg = _("Job error: {error}", log=True)
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                message = message.format(error=e)
                return self.build_response(status, message)
            # Add job.
            try:
                tree_job.add()
            except Exception as e:
                status = False
                message, log_msg = _("Job write error: {error}", log=True)
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                message = message.format(error=e)
                return self.build_response(status, message)
            status = True
            message = _("Job added successfully.")
            return self.build_response(status, message)

        if job_command == "list":
            if not self.is_admin:
                status = False
                message = _("You need to be admin to run this command.")
                return self.build_response(status, message)
            jobs = backend.search(object_type="job",
                                    attribute="uuid",
                                    value="*",
                                    return_type="uuid")
            status = True
            response = "\n".join(jobs)
            return self.build_response(status, response)

        if job_command == "show":
            if not self.is_admin:
                status = False
                message = _("You need to be admin to run this command.")
                return self.build_response(status, message)
            try:
                search_regex = command_args['search_regex']
            except KeyError:
                search_regex = "*"
            status = True
            show_getter = cli.show_getter("job")
            response = show_getter(search_regex=search_regex)
            return self.build_response(status, response)

        if job_command == "del":
            if not self.is_admin:
                status = False
                message = _("You need to be admin to run this command.")
                return self.build_response(status, message)
            try:
                job_uuid = command_args['object_identifier']
            except KeyError:
                message, log_msg = _("Missing job UUID.", log=True)
                self.logger.warning(log_msg)
                status = False
                return self.build_response(status, message)
            job = backend.get_object(uuid=job_uuid)
            if not job:
                message, log_msg = _("Unknown job: {job_uuid}", log=True)
                log_msg = log_msg.format(job_uuid=job_uuid)
                self.logger.warning(log_msg)
                status = False
                message = message.format(job_uuid=job_uuid)
                return self.build_response(status, message)
            try:
                job.delete()
            except Exception as e:
                log_msg = _("Failed to delete job: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                message = "Failed to delete job."
                status = False
                return self.build_response(status, message)
            status = True
            response = "Job deleted."
            return self.build_response(status, response)

        return self.build_response(status, response)

    def handle_tool_commands(self, tool_command, command_args):
        """ Handle 'tool' commands. """
        valid_tool_commands = [
                                "dump_object",
                                "dump_index",
                                "force_sync",
                            ]

        if len(tool_command) < 2:
            status = False
            message = _("Missing tool sub command: {command}")
            message = message.format(command=tool_command)
            return self.build_response(status, message)

        # Check if we got a valid command
        if not tool_command in valid_tool_commands:
            status = False
            message = _("Unknown tool command: {command}")
            message = message.format(command=tool_command)
            return self.build_response(status, message)

        if tool_command == "dump_object":
            return self.dump_object(tool_command, command_args)

        if tool_command == "dump_index":
            return self.dump_index(tool_command, command_args)

        if tool_command == "force_sync":
            return self.force_sync(tool_command, command_args)

    def handle_backend_commands(self, backend_command, command_args):
        """ Handle 'backend' commands. """
        status = False
        response = ""

        valid_backend_commands = [  "search",
                                    "import",
                                    "restore",
                                    "get_uuid",
                                ]

        if len(backend_command) < 2:
            status = False
            message = _("Missing backend sub command: {command}")
            message = message.format(command=backend_command)
            return self.build_response(status, message)

        # Check if we got a valid command
        if not backend_command in valid_backend_commands:
            status = False
            message = _("Unknown command: {command}")
            message = message.format(command=backend_command)
            return self.build_response(status, message)

        if backend_command == "get_uuid":
            try:
                object_id = command_args['object_id']
            except Exception:
                message = "MGMT_INCOMPLETE_COMMAND"
                status = False
                return self.build_response(status, message)

            object_id = oid.get(object_id=object_id)
            # Only legitimate use is resolving script OIDs (get_script_uuid);
            # restrict non-admins to that so this cannot be used as a general
            # cross-realm/site object existence/UUID oracle.
            if not self.is_admin and object_id.object_type != "script":
                response = _("Error getting UUID: {id}").format(id=object_id)
                status = False
                return self.build_response(status, response)
            try:
                response = backend.get_uuid(object_id)
                status = True
            except Exception as e:
                response = _("Error getting UUID: {id}: {error}")
                response = response.format(id=object_id, error=e)
                status = False
                config.raise_exception()

        if backend_command == "import":
            if not self.is_admin:
                status = False
                message = _("You need to be admin to run this command.")
                return self.build_response(status, message)

            try:
                object_id = command_args['object_id']
            except Exception:
                message = "MGMT_INCOMPLETE_COMMAND"
                status = False
                return self.build_response(status, message)
            try:
                password = command_args['password']
            except Exception:
                password = None
            # As text: the command line makes a number of a password
            # that is only digits, and deriving the key from it ended in
            # an AttributeError.
            if password is not None:
                password = str(password)

            # Decode object config and convert it to dict.
            object_config = command_args.pop("object_config")
            object_config = json.decode(object_config, encoding="base64")

            # Only objects of our realm and site. An import writes the
            # object as it is in the file, and one of another site would
            # be written here past everything that site says about it.
            # The OID of a user or token has no site, so the SITE (UUID)
            # in the object counts too. It is not one of the encrypted
            # values of an export.
            #
            # The realm and the sites themselves can be imported, as
            # with restore: a site object names its own site, not ours.
            try:
                x_oid = oid.get(object_id=object_id)
            except Exception as e:
                return self.build_response(False, str(e))
            foreign_object = x_oid.realm != config.realm
            if x_oid.object_type not in ("realm", "site"):
                if x_oid.site and x_oid.site != config.site:
                    foreign_object = True
                object_site = object_config.get('SITE')
                if object_site and object_site != config.site_uuid:
                    foreign_object = True
            if foreign_object:
                message = _("Only objects of this realm and site can be imported: {object_id}")
                message = message.format(object_id=object_id)
                return self.build_response(False, message)

            try:
                key_salt = object_config.pop("ENC_SALT")
            except Exception:
                key_salt = None

            aes_key = None
            if password:
                if not key_salt:
                    status = False
                    message = _("Object config misses encryption key salt.")
                    return self.build_response(status, message)
                # Through the module that will do the decrypting, the
                # same way export_config derives it. The generic hash
                # hands out a hex string, which is no key for FERNET.
                x = config.disk_encryption_mod.derive_key(password,
                            salt=key_salt,
                            hash_type=config.object_export_hash_type)
                aes_key = x['key']
            if key_salt:
                if not password:
                    status = False
                    message = _("Object config is encrypted. Use --password.")
                    return self.build_response(status, message)

            # Named in the lists as well, and not only put in the
            # dicts: the arguments of a job are picked out by name, and
            # a value that is only in args or opt_args is never passed
            # on (get_method_args). Without the lists, import_config()
            # was called with no object_config at all.
            #
            # args is the fallback for what the method must have,
            # opt_args for what it may have -- an optional argument
            # that sits in args is skipped there on purpose.
            _args = ['object_config']
            _opt_args = ['object_id', 'aes_key']
            args = {'object_config' : object_config}
            opt_args = {
                'object_id' : object_id,
                'aes_key'   : aes_key,
            }

            try:
                status, \
                response = self.start_job(name="import_object",
                                    target_method=backend.import_config,
                                    args=args, opt_args=opt_args,
                                    _args=_args, _opt_args=_opt_args,
                                    command_args=command_args,
                                    process=True,
                                    thread=False)
            except Exception as e:
                config.raise_exception()
                response = _("Error running command: {command}: {error}")
                response = response.format(command=backend_command, error=e)
                status = False

        if backend_command == "restore":
            if not self.is_admin:
                status = False
                message = _("You need to be admin to run this command.")
                return self.build_response(status, message)
            try:
                object_data = command_args.pop('object_data')
                object_id = object_data['object_id']
                object_config = object_data['object_config']
            except Exception:
                message = "MGMT_INCOMPLETE_COMMAND"
                status = False
                return self.build_response(status, message)

            # Only objects of our realm and site, as with import. A
            # restore writes the object as it is in the file, and one of
            # another site would be written here past everything that
            # site says about it. A whole node is restored with -d,
            # which does not come here.
            #
            # The realm and the sites themselves stay restorable: they
            # are what the objects of a site hang from, and a site
            # object names its own site, not ours.
            #
            # The OID of a user or token has no site, so for those the
            # site is the one in the object (SITE, its UUID).
            try:
                x_oid = oid.get(object_id=object_id)
            except Exception as e:
                return self.build_response(False, str(e))
            foreign_object = x_oid.realm != config.realm
            if x_oid.object_type not in ("realm", "site"):
                if x_oid.site and x_oid.site != config.site:
                    foreign_object = True
                object_site = object_config.get('SITE')
                if object_site and object_site != config.site_uuid:
                    foreign_object = True
            if foreign_object:
                message = _("Only objects of this realm and site can be restored: {object_id}")
                message = message.format(object_id=object_id)
                return self.build_response(False, message)

            try:
                _args = command_map['backup']['exists']['restore_object']['args']
            except KeyError:
                _args = []

            try:
                _opt_args = command_map['backup']['exists']['restore_object']['oargs']
            except KeyError:
                _opt_args = []

            try:
                job_type = command_map['backup']['exists']['restore_object']['job_type']
            except Exception:
                job_type = "thread"

            if job_type == "thread":
                job_thread = True
                job_process = False
            elif job_type == "process":
                job_process = True
                job_thread = False
            elif job_type is None:
                # No thread nor process of its own: start_job() runs it here.
                job_process = False
                job_thread = False
            else:
                msg = _("Unknown job type: {type}")
                msg = msg.format(type=job_type)
                raise OTPmeException(msg)

            args = {'object_data':object_data}
            try:
                status, \
                response = self.start_job(name="restore_object",
                                    target_method=backup.restore_object,
                                    args=args, command_args=command_args,
                                    _args=_args, _opt_args=_opt_args,
                                    process=job_process,
                                    thread=job_thread)
            except Exception as e:
                config.raise_exception()
                response = _("Error running command: {command}: {error}")
                response = response.format(command=backend_command, error=e)
                status = False

        if backend_command == "search":
            try:
                search_command = command_args['search_command']
                search_command = decode(search_command, "base64")
                search_command = search_command.split("\0")
            except Exception:
                message = "MGMT_INCOMPLETE_COMMAND"
                status = False
                return self.build_response(status, message)
            object_type = None
            attribute = None
            value = None
            return_type = "full_oid"

            for p in search_command:
                try:
                    # Only at the first "=": a value may contain one
                    # itself (value=openssl=*).
                    n, v = p.split("=", 1)
                    # replace leading whitespace (allow ", " as delemiter on command line)
                    n = re.sub('^[ ]*', r'', n)
                    if n == "object_type":
                        object_type = v
                    if n == "attribute":
                        attribute = v
                    if n == "value":
                        value = v
                    if n == "return_type":
                        return_type = v
                except Exception:
                    message = _("Syntax error: {command}")
                    message = message.format(command=search_command)
                    status = False
                    return self.build_response(status, message)

            if not attribute or (attribute and not value):
                message = "MGMT_INCOMPLETE_COMMAND"
                status = False
                return self.build_response(status, message)

            verify_acls = []
            if not self.is_admin:
                # Build ACL that checks if user is allowed to search the attribute.
                if attribute.startswith("ldif:"):
                    acl = f"view_public:attribute:{attribute}"
                else:
                    acl = f"view_public:{attribute}"
                verify_acls = [acl]
                # The ACL is on the attribute searched for, and says
                # nothing about what comes back. return_type=ldif handed
                # out the whole LDIF of every object found, past the
                # attribute by attribute check ldapd does.
                if return_type not in SEARCH_PUBLIC_RETURN_TYPES:
                    message = _("Permission denied: return_type={return_type}")
                    message = message.format(return_type=return_type)
                    return self.build_response(False, message)

            # Check for integer attribute.
            if attribute.startswith("ldif:"):
                at = ":".join(attribute.split(":")[1:])
                try:
                    at_type = config.ldap_attribute_types[at].equality
                except KeyError:
                    message = _("Unknown attribute: {attribute}")
                    message = message.format(attribute=attribute)
                    return self.build_response(False, message)
                if at_type == "integerMatch":
                    value = int(value)

            try:
                search_result = backend.search(attribute=attribute,
                                                value=value,
                                                object_type=object_type,
                                                return_type=return_type,
                                                verify_acls=verify_acls,
                                                realm=config.realm,
                                                site=config.site)
                # Make sure we return all results as str().
                if return_type == "checksum":
                    response = "\n".join(f"{str(x[0])} {str(x[1])}"
                                                for x in search_result)
                else:
                    response = "\n".join(str(x) for x in search_result)
                status = True
            except SizeLimitExceeded as e:
                response = e
                status = False
            except SearchException as e:
                response = _("Error running search: {error}")
                response = response.format(error=e)
                status = False
            except UnknownObjectType as e:
                response = _("Error running search: {error}")
                response = response.format(error=e)
                status = False
            except Exception as e:
                #config.raise_exception()
                response = _("Internal server error.")
                log_msg = _("Unhandled exception running search: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                logger.critical(log_msg)

        return self.build_response(status, response)

    def handle_deploy_commands(self, deploy_command, command_args):
        """ Handle 'deploy' commands: the configuration management of
        hosts, see lib/deploy.py. """
        from otpme.lib import deploy
        valid_deploy_commands = {
                        'add'       : deploy.add_job,
                        'list'      : deploy.list_jobs,
                        'show'      : deploy.show_job,
                        'results'   : deploy.show_results,
                        'ack'       : deploy.ack_job,
                        'cancel'    : deploy.cancel_job,
                        }
        if not deploy_command:
            message = _("Missing deploy sub command.")
            return self.build_response(False, message)
        try:
            target_method = valid_deploy_commands[deploy_command]
        except KeyError:
            message = _("Unknown command: {command}")
            message = message.format(command=deploy_command)
            return self.build_response(False, message)

        try:
            _args = command_map['deploy']['exists'][deploy_command]['args']
        except KeyError:
            _args = []

        try:
            _opt_args = command_map['deploy']['exists'][deploy_command]['oargs']
        except KeyError:
            _opt_args = []

        try:
            status, \
            response = self.start_job(name=f"deploy_{deploy_command}",
                                target_method=target_method,
                                args={}, _args=_args,
                                _opt_args=_opt_args,
                                command_args=command_args,
                                process=False,
                                thread=True)
        except Exception as e:
            config.raise_exception()
            status = False
            response = _("Error running command: {command}: {error}")
            response = response.format(command=deploy_command, error=e)
        return self.build_response(status, response)

    def handle_inventory_commands(self, inventory_command, command_args):
        """ Handle 'inventory' commands: the system and the packages of
        hosts, see lib/inventory.py. """
        from otpme.lib import inventory
        valid_inventory_commands = {
                        'show'      : inventory.show_inventory,
                        'packages'  : inventory.list_packages,
                        'hardware'  : inventory.show_hardware,
                        'search'    : inventory.search_inventory,
                        'systems'   : inventory.show_systems,
                        'available' : inventory.list_available,
                        }
        if not inventory_command:
            message = _("Missing inventory sub command.")
            return self.build_response(False, message)
        try:
            target_method = valid_inventory_commands[inventory_command]
        except KeyError:
            message = _("Unknown command: {command}")
            message = message.format(command=inventory_command)
            return self.build_response(False, message)

        try:
            _args = command_map['inventory']['exists'][inventory_command]['args']
        except KeyError:
            _args = []

        try:
            _opt_args = command_map['inventory']['exists'][inventory_command]['oargs']
        except KeyError:
            _opt_args = []

        try:
            status, \
            response = self.start_job(name=f"inventory_{inventory_command}",
                                target_method=target_method,
                                args={}, _args=_args,
                                _opt_args=_opt_args,
                                command_args=command_args,
                                process=False,
                                thread=True)
        except Exception as e:
            config.raise_exception()
            status = False
            response = _("Error running command: {command}: {error}")
            response = response.format(command=inventory_command, error=e)
        return self.build_response(status, response)

    def handle_trash_commands(self, trash_command, command_args):
        """ Handle 'trash' commands. """
        from otpme.lib.trash import empty
        from otpme.lib.trash import dump
        from otpme.lib.trash import delete
        from otpme.lib.trash import restore
        from otpme.lib.trash import show_trash
        status = False
        response = ""

        valid_trash_commands = [  "show",
                                    "restore",
                                    "empty",
                                    "dump",
                                    "del",
                                ]

        if len(trash_command) < 2:
            status = False
            message = _("Missing trash sub command: {command}")
            message = message.format(command=trash_command)
            return self.build_response(status, message)

        # Check if we got a valid command
        if not trash_command in valid_trash_commands:
            status = False
            message = _("Unknown command: {command}")
            message = message.format(command=trash_command)
            return self.build_response(status, message)

        try:
            _args = command_map['trash']['exists'][trash_command]['args']
        except KeyError:
            _args = []

        try:
            _opt_args = command_map['trash']['exists'][trash_command]['oargs']
        except KeyError:
            _opt_args = []

        try:
            job_type = command_map['trash']['exists'][trash_command]['job_type']
        except Exception:
            job_type = "thread"

        if job_type == "thread":
            job_thread = True
            job_process = False
        elif job_type == "process":
            job_process = True
            job_thread = False
        elif job_type is None:
            # No thread nor process of its own: start_job() runs it here.
            job_process = False
            job_thread = False
        else:
            msg = _("Unknown job type: {type}")
            msg = msg.format(type=job_type)
            raise OTPmeException(msg)

        if trash_command == "show":
            try:
                status, \
                response = self.start_job(name="trash_show",
                                    target_method=show_trash,
                                    args={}, _args=_args,
                                    _opt_args=_opt_args,
                                    command_args=command_args,
                                    process=job_process,
                                    thread=job_thread)
            except Exception as e:
                config.raise_exception()
                response = _("Error running command: {command}: {error}")
                response = response.format(command=trash_command, error=e)

        if trash_command == "restore":
            try:
                trash_id = command_args.pop('object_identifier')
                command_args['trash_id'] = trash_id
            except Exception:
                message = "MGMT_INCOMPLETE_COMMAND"
                status = False
                return self.build_response(status, message)

            try:
                status, \
                response = self.start_job(name="trash_restore",
                                    target_method=restore,
                                    args={}, _args=_args,
                                    _opt_args=_opt_args,
                                    command_args=command_args,
                                    process=job_process,
                                    thread=job_thread)
            except Exception as e:
                config.raise_exception()
                response = _("Error running command: {command}: {error}")
                response = response.format(command=trash_command, error=e)

        if trash_command == "dump":
            try:
                trash_id = command_args.pop('object_identifier')
            except Exception:
                message = "MGMT_INCOMPLETE_COMMAND"
                status = False
                return self.build_response(status, message)

            try:
                object_id = command_args.pop('object_id')
            except Exception:
                message = "MGMT_INCOMPLETE_COMMAND"
                status = False
                return self.build_response(status, message)

            args = {'trash_id':trash_id, 'object_id':object_id}
            try:
                status, \
                response = self.start_job(name="trash_dump",
                                    target_method=dump,
                                    args=args, _args=_args,
                                    _opt_args=_opt_args,
                                    command_args=command_args,
                                    process=job_process,
                                    thread=job_thread)
            except Exception as e:
                config.raise_exception()
                response = _("Error running command: {command}: {error}")
                response = response.format(command=trash_command, error=e)

        if trash_command == "del":
            try:
                trash_id = command_args.pop('object_identifier')
                command_args['trash_id'] = trash_id
            except Exception:
                message = "MGMT_INCOMPLETE_COMMAND"
                status = False
                return self.build_response(status, message)
            # Removing one entry for good is what empty does for all of
            # them, so the same parameter decides. Without it a user
            # who may not empty the trash removed their entries one by
            # one.
            if not self.is_admin and config.auth_token:
                allow_trash_del = config.auth_token.get_config_parameter("allow_non_admin_trash_empty")
                if not allow_trash_del:
                    status = False
                    response = _("You need to be admin to run this command.")
                    return self.build_response(status, response)

            try:
                status, \
                response = self.start_job(name="trash_delete",
                                    target_method=delete,
                                    args={}, _args=_args,
                                    _opt_args=_opt_args,
                                    command_args=command_args,
                                    process=job_process,
                                    thread=job_thread)
            except Exception as e:
                config.raise_exception()
                response = _("Error running command: {command}: {error}")
                response = response.format(command=trash_command, error=e)

        if trash_command == "empty":
            full = False
            auth_token = None
            # self.is_admin also holds in API mode, where there is no token.
            if self.is_admin:
                full = True
            elif config.auth_token:
                allow_trash_empty = config.auth_token.get_config_parameter("allow_non_admin_trash_empty")
                if not allow_trash_empty:
                    status = False
                    response = _("You need to be admin to run this command.")
                    return self.build_response(status, response)
                auth_token = config.auth_token.rel_path
            # We have to override client command args to prevent client from
            # setting "full" and "auth_token".
            command_args['full'] = full
            command_args['auth_token'] = auth_token
            try:
                status, \
                response = self.start_job(name="trash_empty",
                                    target_method=empty,
                                    args={}, _args=_args,
                                    _opt_args=_opt_args,
                                    command_args=command_args,
                                    process=job_process,
                                    thread=job_thread)
            except Exception as e:
                config.raise_exception()
                response = _("Error running command: {command}: {error}")
                response = response.format(command=trash_command, error=e)

        return self.build_response(status, response)

    # --- Special-command handlers ---------------------------------------
    #
    # _process dispatches non-tree-object commands to these via
    # getattr(self, f"_cmd_{command}"). Each handler receives the same
    # (subcommand, command_args) signature even if it doesn't need
    # subcommand, and returns self.build_response(status, response).
    # --------------------------------------------------------------------

    def _cmd_get_share(self, subcommand, command_args):
        from otpme.lib import stuff
        try:
            share_id = command_args['share_id']
        except KeyError:
            return self.build_response(False, "Missing <share_id>")
        # A client may leave the realm out of the ID, then it is ours.
        try:
            share_realm, \
            share_site, \
            share_name = stuff.split_share_id(share_id)
        except Exception:
            response = _("Invalid share id: {id}").format(id=share_id)
            return self.build_response(False, response)
        result = backend.search(object_type="share",
                                attribute="name",
                                value=share_name,
                                realm=share_realm,
                                site=share_site,
                                return_type="instance")
        if not result:
            response = _("Unknown share: {name}").format(name=share_name)
            return self.build_response(False, response)
        share = result[0]
        # Only return a share the caller is actually entitled to (mirrors
        # _cmd_get_shares), so a non-admin user cannot enumerate arbitrary
        # shares' node topology / encryption state across sites. Use the
        # same "Unknown share" response for a non-entitled share so it is
        # indistinguishable from a non-existent one (no existence oracle).
        if not self.is_admin:
            user_shares = config.auth_token.get_shares(skip_disabled=True,
                                                    return_type="uuid")
            entitled = share.uuid in user_shares
            if entitled and share.limit_by_hosts:
                entitled = share.is_assigned_host(self.peer.uuid,
                                                include_groups=True,
                                                include_roles=True)
            if not entitled:
                response = _("Unknown share: {name}").format(name=share_name)
                return self.build_response(False, response)
        share_nodes = share.get_nodes(include_pools=True,
                                    return_type="instance")
        # A share with no enabled node is not given out, the same as
        # in _cmd_get_shares.
        if not share_nodes:
            response = _("Share has no enabled node: {name}").format(name=share_name)
            return self.build_response(False, response)
        node_fqdns = [node.fqdn for node in share_nodes]
        share_id = share.share_id
        shares = {
            share_id: {
                'name':      share.name,
                'realm':     share.realm,
                'site':      share.site,
                'nodes':     node_fqdns,
                'encrypted': share.encrypted,
                'sotp_signing': share.sotp_signing,
                'mount_timeout': share.mount_timeout,
            }
        }
        return self.build_response(True, shares)

    def _cmd_get_shares(self, subcommand, command_args):
        from otpme.lib import stuff
        shares = stuff.get_user_shares(auth_token=config.auth_token,
                                        host_uuid=self.peer.uuid)
        return self.build_response(True, shares)

    def _cmd_get_pass_cache(self, subcommand, command_args):
        """ The passwords the login user may keep on the asking host.

        For otpme-agent, which keeps them there for offline use. Which
        host asks is the peer of this connection and not something the
        host says: password_offline_cache names the hosts that may keep
        them, and a host could say anything.
        """
        from otpme.lib.classes import otpme_password
        if self.peer.type != "host":
            response = _("Passwords are kept for offline use on hosts only.")
            return self.build_response(False, response)
        try:
            user = otpme_password.get_caller()
        except OTPmeException as e:
            return self.build_response(False, str(e))
        cache = otpme_password.get_pass_cache(user, self.peer.uuid)
        return self.build_response(True, cache)

    def _cmd_get_token_type(self, subcommand, command_args):
        try:
            token_path = command_args['token_path']
        except KeyError:
            return self.build_response(False, "Missing <token_path>")
        # Pin to the caller's own realm/site and require a view ACL for
        # non-admins (mirrors the backend 'search' branch), so this cannot
        # be used as a cross-site token existence/type oracle.
        verify_acls = []
        if not self.is_admin:
            verify_acls = ["view_public:rel_path"]
        result = backend.search(object_type="token",
                                attribute="rel_path",
                                value=token_path,
                                realm=config.realm,
                                site=config.site,
                                verify_acls=verify_acls,
                                return_attributes=['token_type'])
        if not result:
            response = _("Unknown token: {path}").format(path=token_path)
            return self.build_response(False, response)
        return self.build_response(True, result[0])

    def _cmd_get_policy_type(self, subcommand, command_args):
        try:
            policy_name = command_args['policy_name']
        except KeyError:
            return self.build_response(False, "Missing <policy_name>")
        # Pin to the caller's own realm/site and require a view ACL for
        # non-admins (mirrors the backend 'search' branch), so this cannot
        # be used as a cross-site policy existence/type oracle.
        verify_acls = []
        if not self.is_admin:
            verify_acls = ["view_public:name"]
        result = backend.search(object_type="policy",
                                attribute="name",
                                value=policy_name,
                                realm=config.realm,
                                site=config.site,
                                verify_acls=verify_acls,
                                return_attributes=['policy_type'])
        if not result:
            response = _("Unknown policy: {name}").format(name=policy_name)
            return self.build_response(False, response)
        return self.build_response(True, result[0])

    def _cmd_reset_reauth(self, subcommand, command_args):
        try:
            config.last_reauth.pop(config.auth_token.uuid)
        except KeyError:
            pass
        message = _("Reauth reset.")
        return self.build_response(True, message)

    def _cmd_do_reauth(self, subcommand, command_args):
        try:
            status, \
            response = self.start_job(name="do_reauth",
                                target_method=self.do_reauth,
                                command_args=command_args,
                                process=False,
                                thread=True)
        except Exception as e:
            #config.raise_exception()
            message = _("Error running command: {command}: {error}")
            message = message.format(command=subcommand, error=e)
            status = False
            return self.build_response(status, message)
        return self.build_response(True, response)

    def _cmd_change_user_default_group(self, subcommand, command_args):
        return self.change_user_default_group(command_args)

    def _cmd_move_object(self, subcommand, command_args):
        return self.move_object(command_args)

    def _cmd_backend(self, subcommand, command_args):
        return self.handle_backend_commands(subcommand, command_args)

    def _cmd_job(self, subcommand, command_args):
        return self.handle_job_commands(subcommand, command_args)

    def _cmd_trash(self, subcommand, command_args):
        return self.handle_trash_commands(subcommand, command_args)

    def _cmd_deploy(self, subcommand, command_args):
        return self.handle_deploy_commands(subcommand, command_args)

    def _cmd_inventory(self, subcommand, command_args):
        return self.handle_inventory_commands(subcommand, command_args)

    def _cmd_tool(self, subcommand, command_args):
        return self.handle_tool_commands(subcommand, command_args)

    def _cmd_check_duplicate_ids(self, subcommand, command_args):
        # Reports names plus uid/gid of every object sharing an ID, across
        # the whole realm and all its sites, without consulting a single
        # ACL. That is a maintenance task, like the other dump and mass
        # commands next to it.
        if not self.is_admin:
            return self.build_response(False, _("Permission denied."))
        if subcommand == "user":
            id_attribute = "ldif:uidNumber"
        elif subcommand == "group":
            id_attribute = "ldif:gidNumber"
        else:
            return self.build_response(False, _("Need <user> or <group>."))
        result = backend.search(object_type=subcommand,
                                attribute=id_attribute,
                                greater_than=-1,
                                return_attributes=['name', id_attribute])
        all_uids = {}
        duplicates = []
        for x in result:
            x_name = result[x]['name']
            x_uid = result[x][id_attribute][0]
            if x_uid in all_uids:
                x_dup = all_uids[x_uid]
                duplicates.append([x_uid, x_name, x_dup])
            all_uids[x_uid] = x_name
        response = _("No duplicate IDs found.")
        if duplicates:
            response = pprint.pformat(duplicates)
        return self.build_response(True, response)

    def raw_object_allowed(self, object_id):
        """ Whether the caller may see or delete <object_id> as it is
        stored: dump_object, dump_index and delete_object, which go past
        the ACLs of the object.

        An admin. One that is not the superuser not the realm, the sites
        and the nodes, the admin user and its token, and what the site
        keeps from its admins (site_admin_blacklist), the tokens of those
        included. dump_object asked this and the other two did not: an
        admin who could not dump the admin token could delete it.

        Asked of the index for the UUID, so an entry without a file (what
        delete_object is there for) is asked as well; its owner only where
        there is a file to read it from.
        """
        if not self.is_admin:
            return False
        if not config.auth_token or config.auth_token.is_superuser():
            return True
        if object_id.object_type in ['realm', 'site', 'node']:
            return False
        if object_id.object_type == "user":
            if object_id.name == config.admin_user_name:
                return False
        object_uuid = backend.get_uuid(object_id)
        if object_uuid == config.admin_token_uuid:
            return False
        site_admin_blacklist = get_site_admin_blacklist()
        if object_uuid in site_admin_blacklist:
            return False
        if object_id.object_type == "token" \
        and backend.object_exists(object_id):
            object_config = backend.read_config(object_id)
            if object_config.get('OWNER') in site_admin_blacklist:
                return False
        return True

    def dump_object(self, subcommand, command_args):
        try:
            object_id = command_args['object_id']
            object_id = oid.get(object_id=object_id)
        except Exception as e:
            return self.build_response(False, str(e) if str(e) else _("Need OID."))
        # Whether it exists is not for somebody who may not see it.
        if not self.is_admin:
            return self.build_response(False, _("Permission denied."))
        if not backend.object_exists(object_id):
            return self.build_response(False, _("Object does not exist."))
        if not self.raw_object_allowed(object_id):
            return self.build_response(False, _("Permission denied."))
        object_config = backend.read_config(object_id)
        return self.build_response(True, object_config.copy())

    def _cmd_delete_object(self, subcommand, command_args):
        def _delete_object(object_id, force=False, verbose_level=0,
            callback=default_callback, **kwargs):
            object_id = oid.get(object_id=object_id)
            if not backend.index_get(object_id):
                if not backend.object_exists(object_id):
                    return callback.error(_("Object does not exist."))
            if not self.raw_object_allowed(object_id):
                return callback.error(_("Permission denied."))
            if not force:
                ask = callback.ask(_("Delete object? "))
                if str(ask).lower() != "y":
                    return callback.abort()
            try:
                backend.delete_object(object_id, cluster=True)
            except Exception as e:
                msg = _("Error deleting object: {error}").format(error=e)
                return callback.error(msg)
            config.update_data_revision()
            return callback.ok()

        if not self.is_admin:
            return self.build_response(False, _("Permission denied."))
        status = False
        response = ""
        try:
            object_id = command_args['object_id']
        except Exception as e:
            object_id = None
            response = str(e)
        if object_id:
            try:
                status, \
                response = self.start_job(name="delete_object",
                                    target_method=_delete_object,
                                    command_args=command_args,
                                    _args=['object_id'],
                                    process=True,
                                    thread=False)
            except Exception as e:
                config.raise_exception()
                response = _("Error running command: delete_object: {error}")
                response = response.format(error=e)
                status = False
        return self.build_response(status, response)

    def _cmd_mass_object_add(self, subcommand, command_args):
        if not self.is_admin:
            return self.build_response(False, _("Permission denied."))
        if "csv_data" not in command_args:
            return self.build_response(False, _("Missing csv data."))
        try:
            status, \
            response = self.start_job(name="mass_object_add",
                                target_method=self.mass_object_add,
                                command_args=command_args,
                                _args=['csv_data'],
                                _opt_args=['verify_csv', 'procs',
                                        'wait_for_cluster_writes'],
                                process=True,
                                thread=False)
        except Exception as e:
            config.raise_exception()
            response = _("Error running command: mass_object_add: {error}")
            response = response.format(error=e)
            status = False
        return self.build_response(status, response)

    def do_reauth(self, callback=default_callback, **kwargs):
        from otpme.lib import stuff
        msg = _("You need to re-authenticate for this action.")
        callback.send(msg)
        # Verify auth token.
        challenge = stuff.gen_secret(32)
        try:
            callback.auth_jwt(reason="authonaction",
                            challenge=challenge)
        except Exception as e:
            if config.auth_token.uuid in config.last_reauth:
                config.last_reauth.pop(config.auth_token.uuid)
            msg = _("Authentication failed.")
            return callback.error(msg)
        # Set last re-auth time.
        config.last_reauth[config.auth_token.uuid] = time.time()
        return callback.ok()

    def dump_index(self, subcommand, command_args):
        if not self.is_admin:
            return self.build_response(False, _("Permission denied."))
        try:
            object_id = command_args['object_id']
            object_id = oid.get(object_id=object_id)
        except Exception as e:
            return self.build_response(False, str(e))
        if not self.raw_object_allowed(object_id):
            return self.build_response(False, _("Permission denied."))
        try:
            response = backend.index_dump(object_id=object_id,
                                        checksum_ready=True)
        except Exception as e:
            return self.build_response(False, str(e))
        return self.build_response(True, response)

    def force_sync(self, subcommand, command_args):
        """ Write an object whole, so a peer gets it again.

        What OTPmeObject.touch() does, said by OID. The index, the ACLs
        and the LDIF are built out of the object config instead of being
        carried forward by their journals, so a row a journal never got
        around to removing goes.

        By OID, because touch() is a command only tree objects have,
        while the method behind it sits on OTPmeBaseObject and every
        data object inherits it -- a host inventory, a used OTP, a token
        counter. Those are reachable this way and no other.

        The config file is written the usual way, read back and merged.
        Writing it whole would say nothing here: what is put right is
        the index, and the cluster hands the object to the other nodes
        with full_data_update of its own anyway, reading the config off
        disk to send it (ClusterDaemon).
        """
        if not self.is_admin:
            return self.build_response(False, _("Permission denied."))
        try:
            object_id = command_args['object_id']
            object_id = oid.get(object_id=object_id)
        except Exception as e:
            return self.build_response(False, str(e) if str(e) else "Need OID.")
        o = backend.get_object(object_id)
        if not o:
            message = _("Unknown object: {object_id}")
            message = message.format(object_id=object_id)
            return self.build_response(False, message)
        # A session is not written this way at all: it has no _write()
        # of its own kind, it is carried by the cluster and never
        # travels by sync list.
        if not hasattr(o, "_write"):
            message = _("Object type cannot be written this way: {object_type}")
            message = message.format(object_type=object_id.object_type)
            return self.build_response(False, message)
        try:
            o._write(update_last_modified_by=False,
                    use_index_journal=False,
                    full_index_update=True,
                    use_acl_journal=False,
                    full_acl_update=True,
                    full_ldif_update=True)
        except Exception as e:
            log_msg = _("Failed to write object: {object_id}: {error}", log=True)[1]
            log_msg = log_msg.format(object_id=object_id, error=e)
            self.logger.warning(log_msg)
            return self.build_response(False, str(e))
        message = _("Object written: {object_id}")
        message = message.format(object_id=o.oid)
        return self.build_response(True, message)

    def _handle_tree_object_command(self, command, subcommand,
        command_args, object_type):
        """ Generic dispatch for tree-object commands (user, group,
        token, ...). Resolves the target object, looks up the actual
        method via command_map, and runs it directly or via start_job
        depending on the registered job_type. """
        args = {}
        opt_args = {}
        sub_type = None
        status = False
        object_status = "missing"
        response = _("MGMT_INVALID_SYNTAX: Missing {cmd} name")
        response = response.format(cmd=command)
        object_name = None
        object_unit = None
        object_path = None
        job_type = "thread"
        job_name = None
        o = None

        # Make sure cached objects a thrown away.
        try:
            self.use_cached_objects = command_args.pop("_use_cached_objects")
        except KeyError:
            self.use_cached_objects = False
        if not self.use_cached_objects:
            cache.clear(object_type=object_type, keep_func_caches=True)

        # Try to get object identifier from command.
        try:
            object_identifier = command_args['object_identifier']
        except Exception:
            object_identifier = None

        if object_identifier:
            # Handle tree objects.
            if object_type:
                if object_type == "session":
                    session_id = object_identifier
                    try:
                        o = backend.get_sessions(session_id=session_id,
                                                return_type="instance")[0]
                        object_status = "exists"
                    except Exception:
                        response = f"MGMT_INVALID_SESSION_ID: {object_identifier}"
                else:
                    # Check if we add a template.
                    template = False
                    if subcommand == "add":
                        try:
                            template = command_args['template']
                        except Exception:
                            pass

                    # Resolv object path (e.g. user/token)
                    object_rel_path = None
                    # Whether the caller named a unit. The add below sets
                    # object_unit from the default unit, which is not the
                    # same thing and must not narrow the lookup.
                    unit_given = False
                    if "/" in object_identifier:
                        x = oid.resolve_path(object_identifier,
                                            object_type=object_type)
                        object_name = x['name']
                        object_unit = x['unit']
                        unit_given = bool(object_unit)
                        # For a relative path this is the identifier
                        # itself. An absolute one left it at None, and
                        # the types that look themselves up by rel_path
                        # (token, script, unit) then searched for None.
                        object_rel_path = x['rel_path']

                        if object_identifier.startswith("/"):
                            object_path = object_identifier
                    else:
                        object_name = object_identifier
                        object_rel_path = object_identifier

                    if subcommand == "add" and not object_unit:
                        try:
                            object_unit = command_args['_object_unit']
                        except Exception:
                            if template:
                                try:
                                    object_unit = config.get_default_unit("template")
                                except Exception:
                                    pass
                            else:
                                try:
                                    object_unit = self.get_default_unit(object_type)
                                except Exception:
                                    pass

                    # Check if object name does contain invalid chars.
                    if oid.check_name(object_type, object_name):
                        result = None
                        attribute = "name"
                        search_value = object_name

                        # Tokens, scripts and units are always addressed
                        # by their relative path.
                        if object_type in ["token", "script", "unit"]:
                            attribute = "rel_path"
                            search_value = object_rel_path
                        elif unit_given:
                            # A unit was named, so it has to match. It
                            # used to be parsed and then dropped, and
                            # "anyunit/rolename" found the role anyway.
                            attribute = "rel_path"
                            search_value = object_rel_path

                        # Allow dump of public key for users from all sites (used by key script on share mount).
                        search_site = config.site
                        if command == "user" and subcommand == "dump_key":
                            search_site = None

                        # Check if we can find the object on our site.
                        if object_type != "realm" and object_type != "site":
                            # Search for existing object of our own site.
                            try:
                                result = backend.search(object_type=object_type,
                                                        attribute=attribute,
                                                        value=search_value,
                                                        return_type="instance",
                                                        realm=config.realm,
                                                        site=search_site)
                            except LockWaitTimeout as e:
                                message = _("Object locked: {error}")
                                message = message.format(error=e)
                                return self.build_response(False, message)
                            except OTPmeException as e:
                                message = _("Error: {error}")
                                message = message.format(error=e)
                                return self.build_response(False, message)
                        if result:
                            o = result[0]
                            if o.exists(run_policies=True):
                                object_status = "exists"

                        # If we found no object we have to check if this is a
                        # request to add a new object.
                        elif subcommand == "add" or subcommand == "init":
                            # Class getter for new object.
                            class_getter, \
                            getter_args = backend.get_class_getter(object_type)
                            # Get args to get class (e.g. policy type).
                            _getter_args = {}
                            if getter_args:
                                for x in getter_args:
                                    x_arg = getter_args[x]
                                    if x_arg not in command_args:
                                        message = _("Missing argument: {arg}")
                                        message = message.format(arg=x_arg)
                                        return self.build_response(False, message)
                                _getter_args[x_arg] = command_args[x_arg]
                            # Get class.
                            oc = class_getter(**_getter_args)
                            # Instantiate class.
                            try:
                                o = oc(path=object_path,
                                        name=object_name,
                                        unit=object_unit,
                                        realm=config.realm,
                                        site=config.site,
                                        template=template)
                            except Exception as e:
                                config.raise_exception()
                                object_status = "failure"
                                response = _("Error loading object: {error}")
                                response = response.format(error=e)

                        # If this is not a request to add a new object to our
                        # site we have to check if we can find the object on an
                        # other site.
                        else:
                            if object_type == "realm":
                                search_realm = None
                                search_site = None
                            elif object_type == "site":
                                search_realm = config.realm
                                search_site = None
                            else:
                                search_realm = config.realm
                                search_site = config.site

                            # Search for existing object of all sites.
                            result = backend.search(object_type=object_type,
                                                    attribute=attribute,
                                                    value=object_identifier,
                                                    return_type="instance",
                                                    site=search_site,
                                                    realm=search_realm)
                            if result:
                                o = result[0]
                                if o.exists(run_policies=True):
                                    object_status = "exists"
                                if not config.use_api:
                                    if o.type == "site":
                                        site_realm = backend.get_object(object_type="realm",
                                                                        uuid=o.realm_uuid)
                                        master_site = backend.get_object(object_type="site",
                                                                        uuid=site_realm.master)
                                        if not master_site:
                                            message = _("Unknown site: {site}")
                                            message = message.format(site=site_realm.master)
                                            return self.build_response(False, message)
                                        # On site delete we must redirect to the master site.
                                        if subcommand == "del":
                                            allow_site_del = False
                                            if o.name.startswith(f"{config.site}."):
                                                allow_site_del = True
                                            if master_site.uuid == config.site_uuid:
                                                allow_site_del = True
                                            if not allow_site_del:
                                                message = (_("You have to delete sites on the master site."))
                                                return self.build_response(False, message)

                    elif subcommand != "show":
                        response = _("MGMT_INVALID_OBJECT_NAME: {name}")
                        response = response.format(name=object_name)
                        object_status = "failure"

        # Handle some special commands.
        if object_type == "realm":
            if object_status == "exists":
                command_done = False
                if subcommand == "_show_extensions":
                    response = "\n".join(config.extensions)
                    status = True
                    command_done = True

                elif subcommand == "_show_hash_types":
                    response = str("\n".join(hashlib.algorithms))
                    status = True
                    command_done = True

                elif subcommand == "_show_token_types":
                    token_types = config.get_sub_object_types("token")
                    response = "\n".join(token_types)
                    status = True
                    command_done = True

                elif subcommand == "_show_policy_types":
                    supported_policy_types = config.get_sub_object_types("policy")
                    response = "\n".join(supported_policy_types)
                    status = True
                    command_done = True

                elif subcommand == "_show_resolver_types":
                    supported_resolver_types = config.get_sub_object_types("resolver")
                    response = "\n".join(supported_resolver_types)
                    status = True
                    command_done = True

                elif subcommand == "_show_valid_search_attributes":
                    from otpme.lib.extensions import utils
                    utils.load_schemas()
                    ldap_attributes = list(config.ldap_attribute_types)
                    ldap_attributes.sort()
                    otpme_attributes = list(config.otpme_base_attributes)
                    otpme_attributes.sort()
                    search_attributes = otpme_attributes + ["ldif:" + str(i) for i in ldap_attributes]
                    response = str("\n".join(search_attributes))
                    status = True
                    command_done = True

                if command_done:
                    return self.build_response(status, response)
            else:
                if subcommand == "init":
                    if not config.use_api:
                        response = f"MGMT_UNKNOWN_COMMAND: {command} {subcommand}"
                    args = {
                        'realm_master'  : None,
                        'site_address'  : None,
                        'site_fqdn'     : None,
                    }

        # Get object sub type.
        try:
            sub_type_attribute = sub_types[object_type]
            #sub_type = getattr(o, sub_type_attribute)
            sub_type = command_args[sub_type_attribute]
        except Exception:
            pass
        # Try to get command methods.
        try:
            x_type = object_type
            if sub_type:
                x_type = f"{object_type}:{sub_type}"
            try:
                method = command_map[x_type][object_status][subcommand]['method']
            except Exception:
                method = command_map[object_type][object_status][subcommand]['method']

            if isinstance(method, str):
                command_method = getattr(o, method)
            else:
                command_method = method
        except Exception:
            command_method = None

        if object_name and not command_method and object_status != "failure":
            # Not on "failure": the lookup of the object already said
            # what was wrong with it, and there is no command for that
            # status -- so what follows would call every one of those a
            # command nobody knows. A name that cannot be a name is the
            # one that got here most often ("MGMT_INVALID_OBJECT_NAME:
            # yubikey-" turned into "MGMT_UNKNOWN_COMMAND: token sign"),
            # and whoever reads that goes looking for the command.
            try:
                _test = command_map[x_type][object_status]
            except Exception:
                try:
                    _test = command_map[object_type][object_status]
                except Exception:
                    _test = False

            if _test:
                response = f"MGMT_UNKNOWN_OBJECT: {object_identifier}"
                status = False
            else:
                response = f"MGMT_UNKNOWN_COMMAND: {command} {subcommand}"
                status = False

        if command_method:
            # Show command needs special handling.
            if subcommand == "show":
                args = { 'realm' : config.realm }
                opt_args = { 'site' : config.site }
                if object_status == "missing":
                    # With object_name given we will do a regex search.
                    if object_identifier:
                        opt_args['search_regex'] = object_identifier

            # Get required args.
            try:
                _args = command_map[x_type][object_status][subcommand]['args']
            except KeyError:
                try:
                    _args = command_map[object_type][object_status][subcommand]['args']
                except KeyError:
                    _args = []
            # Get optional args.
            try:
                _opt_args = command_map[x_type][object_status][subcommand]['oargs']
            except Exception:
                try:
                    _opt_args = command_map[object_type][object_status][subcommand]['oargs']
                except KeyError:
                    _opt_args = []
            # Get default args.
            try:
                _dargs = command_map[x_type][object_status][subcommand]['dargs']
            except KeyError:
                try:
                    _dargs = command_map[object_type][object_status][subcommand]['dargs']
                except KeyError:
                    _dargs = {}
            try:
                job_type = command_map[x_type][object_status][subcommand]['job_type']
            except Exception:
                job_type = command_map[object_type][object_status][subcommand]['job_type']

            # A command that can live with objects a few seconds behind
            # says so here. See OTPmeJob.start_job().
            try:
                job_cache_interval = command_map[x_type][object_status][subcommand]['cache_update_interval']
            except Exception:
                try:
                    job_cache_interval = command_map[object_type][object_status][subcommand]['cache_update_interval']
                except Exception:
                    job_cache_interval = None

            if job_type == "thread":
                job_thread = True
                job_process = False
            elif job_type == "process":
                job_process = True
                job_thread = False
            elif job_type is None:
                job_process = False
            else:
                msg = _("Unknown job type: {type}")
                msg = msg.format(type=job_type)
                raise OTPmeException(msg)

            # In API mode with enabled debug timing of method calls we must
            # start jobs as threads instead of sub processes to catch all
            # method calls.
            if config.use_api and config.debug_level("debug_timings") > 0:
                if job_process:
                    job_process = False
                    job_thread = False

            # Build job name.
            job_name = f"{object_type} {subcommand}"
            if object_name:
                job_name = f"{job_name} {object_name}"

            if job_type is None:
                try:
                    _method_args = self.get_method_args(command_args, args, _args, opt_args, _opt_args, _dargs)
                except Exception as e:
                    status = False
                    response = _("Failed to get arguments: {e}")
                    response = job_response.format(e=e)
                    return self.build_response(status, response)
                try:
                    response = command_method(**_method_args)
                    status = True
                except Exception as e:
                    response = _("Failed to run command: {error}")
                    response = response.format(error=e)
                    status = False
                    config.raise_exception()
            else:
                try:
                    status, \
                    response = self.start_job(name=job_name,
                                        target_method=command_method,
                                        args=args, _args=_args,
                                        opt_args=opt_args,
                                        _opt_args=_opt_args,
                                        _dargs=_dargs,
                                        command_args=command_args,
                                        process=job_process,
                                        thread=job_thread,
                                        cache_update_interval=job_cache_interval)
                except Exception as e:
                    response = _("Error running command: {cmd}: {error}")
                    response = response.format(cmd=subcommand, error=e)
                    status = False
                    config.raise_exception()

        return self.build_response(status, response)

    def _process(self, command, command_args, **kwargs):
        """ Handle management commands received from connection handler. """
        # Default response should be emtpy.
        response = ""
        # Indicates if the command was successful.
        status = False
        # Will hold callbacks.
        callbacks = {}

        # Check if we got a valid command
        if command not in valid_commands:
            status = False
            message = _("Unknown OTPme command: {cmd}")
            message = message.format(cmd=command)
            return self.build_response(status, message)

        # Try to auth socket user.
        if not self.authenticated and self.client_user:
            try:
                self.handle_socket_auth()
            except Exception as e:
                status = False
                message = str(e)
                return self.build_response(status, message)

        # mgmtd does require an authenticated user.
        if not self.authenticated or not self.username or not config.auth_token:
            if config.daemon_mode:
                status = status_codes.NEED_USER_AUTH
                message = _("Please auth first.")
                return self.build_response(status, message)

        # Check if user session exists and is not expired.
        if config.auth_session:
            if not auth_session_valid(config.auth_session):
                status = False
                message = "AUTH_FAILED"
                return self.build_response(status, message)

        # Handle impersonate token.
        if not config.use_api:
            try:
                impersonate_token = command_args.pop("impersonate_token")
            except KeyError:
                if self.org_auth_token:
                    config.auth_token = self.org_auth_token
                    config.auth_user = self.org_auth_user
                    self.org_auth_token = None
                    self.org_auth_user = None
                config.org_auth_token = None
            else:
                try:
                    token_user = impersonate_token.split("/")[0]
                    token_name = impersonate_token.split("/")[1]
                except Exception:
                    message = _("Invalid token.")
                    return self.build_response(False, message)

                impersonate_token = backend.get_object(object_type="token",
                                                        realm=config.realm,
                                                        user=token_user,
                                                        name=token_name)
                if self.org_auth_token:
                    auth_token = self.org_auth_token
                else:
                    auth_token = config.auth_token
                if not auth_token.is_admin():
                    message = _("Permission denied.")
                    return self.build_response(False, message)
                if not impersonate_token:
                    message = _("Invalid token: {token}")
                    message = message.format(token=impersonate_token)
                    return self.build_response(False, message)
                if impersonate_token.uuid == config.admin_token_uuid:
                    message = _("Permission denied.")
                    return self.build_response(False, message)
                # Check site admin blacklist.
                site_admin_blacklist = get_site_admin_blacklist()
                if impersonate_token.uuid in site_admin_blacklist:
                    message = _("Permission denied.")
                    return self.build_response(False, message)
                if impersonate_token.owner_uuid in site_admin_blacklist:
                    message = _("Permission denied.")
                    return self.build_response(False, message)
                if impersonate_token.uuid == auth_token.uuid:
                    message = _("Cannot impersonate own token.")
                    return self.build_response(False, message)
                # The client sends the token with every request of the
                # connection, the ones that fetch the result of a job or
                # answer its questions too. Logged where it starts or
                # changes, not for each of them: one command gave two
                # lines and more.
                impersonating = False
                if self.org_auth_token and config.auth_token:
                    if config.auth_token.uuid == impersonate_token.uuid:
                        impersonating = True
                if not impersonating:
                    log_msg = _("User impersonated token: {auth_token}: {token}", log=True)[1]
                    log_msg = log_msg.format(auth_token=auth_token.rel_path,
                                            token=impersonate_token.rel_path)
                    self.logger.info(log_msg)
                    audit_logger = config.audit_logger
                    if audit_logger:
                        audit_logger.info(log_msg)
                if not self.org_auth_token:
                    self.org_auth_token = config.auth_token
                    self.org_auth_user = config.auth_user
                config.org_auth_token = self.org_auth_token
                config.auth_token = impersonate_token
                config.auth_user = backend.get_object(object_type="user",
                                                uuid=config.auth_token.owner_uuid)

        # Enable localization for user.
        if config.auth_user:
            try:
                language = command_args['_locale_language']
            except KeyError:
                pass
            else:
                if config.auth_user.language is not None:
                    if config.auth_user.language_set:
                        language = config.auth_user.language
                config.setup_locale(language)

        # Check if authenticated user is admin.
        self.is_admin = False
        if config.auth_token:
            if config.auth_token.is_admin():
                self.is_admin = True
        elif config.use_api:
            self.is_admin = True

        # Try to get job UUID and callbacks.
        try:
            job_uuid = command_args.pop('job_uuid')
        except KeyError:
            job_uuid = None

        # If a job exists handle it.
        if job_uuid:
            # Get callbacks
            for i in dict(command_args):
                if not i.startswith("callback:"):
                    continue
                callbacks[i] = command_args.pop(i)

            if command == "stop_job":
                stop = True
            else:
                stop = False
            # Handle job callbacks
            status, \
            response = self.handle_job(job_uuid=job_uuid,
                                    callbacks=callbacks,
                                    stop=stop)
            return self.build_response(status, response)

        if not config.use_api:
            try:
                self.check_cluster_status()
            except Exception as e:
                message = str(e)
                status = status_codes.CLUSTER_NOT_READY
                return self.build_response(status, message)

        # If no job exists handle commands.
        object_type = None

        # Get subcommand.
        try:
            subcommand = command_args['subcommand']
        except KeyError:
            status = False
            response = "Missing subcommand."
            return self.build_response(status, response)

        # Check if we got a "object command" (e.g. user, group ...)
        if command in config.tree_object_types or command == "session":
            object_type = command

        # Special-command dispatch — see the _cmd_* methods above.
        # Tree-object commands (user, group, token, ...) flow through
        # to _handle_tree_object_command() below.
        special_handler = getattr(self, f"_cmd_{command}", None)
        if special_handler is not None:
            return special_handler(subcommand, command_args)

        return self._handle_tree_object_command(command, subcommand,
                                                command_args, object_type)

    def _close(self):
        """ Stop ourselves. """
        pass

# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" Run a REST command the way mgmtd runs it.

The object is found with resolve_command_object(), the method with
lookup_command() and its arguments with get_method_args(), all of them
from mgmt1, so a command does the same over REST as over mgmtd. It runs
as an OTPmeJob in the worker that got the request, with RestCallback:
what the command says is kept for the answer, and a command that wants
to ask something is stopped (409). There is nobody to answer, and
--force is set for every command, so the questions that are left are
the ones REST cannot answer (a password, a key). Interactive policies
(authonaction) are off in restd, see post_fork() in daemon/restd.py.
"""
import os
import time
import pprint
import functools

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import cache
from otpme.lib import config
from otpme.lib import multiprocessing
from otpme.lib.rest import schema
from otpme.lib.job.callback import JobCallback
from otpme.lib.job.otpme_job import OTPmeJob

from otpme.lib.exceptions import *

# HTTP status of each outcome.
HTTP_OK = 200
HTTP_BAD_REQUEST = 400
HTTP_NOT_FOUND = 404
HTTP_CONFLICT = 409
HTTP_FAILED = 422
HTTP_UNAVAILABLE = 503

class RestQuestion(OTPmeException):
    """ A command asked something. """
    pass

class RestCallback(JobCallback):
    """ The callback of a REST job.

    Keeps what the command sends, for the answer. Ends the command at
    the first question: there is no client to answer it.
    """
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # (ok, message) of each message, in order.
        self.messages = []
        # What the command asked, None if it did not.
        self.question = None

    def send(self, message='\0OTPME_NULL\0', error=False,
        command=None, timeout=1, ignore_escaping=False):
        """ Keep a message for the answer. """
        if command == "job_end":
            return True
        if not self.enabled:
            return message
        if self.only_errors and not error:
            return None
        if message is None or message == '\0OTPME_NULL\0':
            return True
        if not isinstance(message, str):
            message = pprint.pformat(message)
        self.messages.append((not error, message))
        self.last_used = time.time()
        return True

    def keepalive(self, timeout=1):
        """ Nobody waits for a sign of life. """
        return True

    def _refuse(self, question):
        self.question = str(question)
        msg = _("The command asked something, which the REST API cannot answer: {question}")
        msg = msg.format(question=self.question)
        raise RestQuestion(msg)

    def ask(self, message, input_prefill=None, timeout=1):
        return self._refuse(message)

    def askpass(self, prompt, null_ok=False, timeout=1):
        return self._refuse(prompt)

    def _send_message(self, message_id, message, timeout=1, convert_type=True):
        """ Every other question (a key to make, a JWT to get, ...). """
        return self._refuse(_("a request to the client"))

class RestDataCallback(RestCallback):
    """ The callback of a command that answers with data too.

    The method runs with _caller="API" and gives a list, which
    callback.ok() sends here (the job runs as "CLIENT", so the errors
    reach the answer). The list is kept as the data, and it is the
    output too, one entry a line, as on the command line.
    """
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.data = None

    def send(self, message='\0OTPME_NULL\0', error=False,
        command=None, timeout=1, ignore_escaping=False):
        if isinstance(message, (list, tuple)) and not error:
            self.data = list(message)
            # The rows of show: data only, its footer says how many.
            if any(isinstance(x, dict) for x in message):
                return True
            message = "\n".join(str(x) for x in message)
            # An empty list says nothing.
            if not message:
                return True
        return super().send(message, error=error, command=command,
                            timeout=timeout, ignore_escaping=ignore_escaping)

def data_method(method):
    """ Some methods give their list back without callback.ok() when
    called with _caller="API". The job would take a list for its status,
    and an empty one for a failure: send it, and say it worked. """
    @functools.wraps(method)
    def wrapper(*args, **kwargs):
        value = method(*args, **kwargs)
        if isinstance(value, (list, tuple)):
            kwargs['callback'].send(value)
            return True
        return value
    return wrapper

def result(http_status, status, output="", error=None, data=None):
    """ The answer of a request: (HTTP status, JSON body). """
    body = {'status': status, 'output': output}
    if error is not None:
        body['error'] = error
    if data is not None:
        body['data'] = data
    return http_status, body

def error_result(http_status, error):
    return result(http_status, False, error=error)

def check_master():
    """ None if we may run commands, else the reason why not. """
    from otpme.lib.daemon.clusterd import check_cluster_status
    try:
        check_cluster_status()
    except Exception as e:
        return str(e)
    try:
        master_node = multiprocessing.master_node['master']
    except Exception:
        master_node = None
    if master_node != config.host_data['name']:
        return _("Not the master node.")
    return None

def get_output(callback, status, message):
    """ What the command said, as one text. """
    lines = [x[1] for x in callback.messages]
    if message and not isinstance(message, str):
        message = pprint.pformat(message)
    if message and message not in lines:
        lines.append(message)
    return "\n".join(lines)

def map_token_command(subcommand, object_identifier, command_args):
    """ "token add/del alice/rest1" is "user add_token/del_token alice"
    for mgmtd, as for the command line (handle_token_add_del_command()).

    Returns (object_type, subcommand, object_identifier).
    """
    try:
        token_user, token_name = object_identifier.split("/")
    except (AttributeError, ValueError):
        msg = _("Token needs user/name: {token}")
        msg = msg.format(token=object_identifier)
        raise schema.RestBadRequest(msg) from None
    if not token_user or not token_name:
        msg = _("Token needs user/name: {token}")
        msg = msg.format(token=object_identifier)
        raise schema.RestBadRequest(msg)
    command_args['token_name'] = token_name
    return "user", f"{subcommand}_token", token_user

def run_command(object_type, subcommand, body, token=None, help_map=None):
    """ Run a command for a REST request.

    token is the jwt token the request came with. config.auth_token and
    config.auth_user must be set to it and its user (see app.py).

    Returns (HTTP status, JSON body).
    """
    from otpme.lib.protocols.server import mgmt1
    if not isinstance(body, dict):
        return error_result(HTTP_BAD_REQUEST, _("The request needs a JSON object."))
    object_identifier = body.get('object')
    if object_identifier is not None and not isinstance(object_identifier, str):
        return error_result(HTTP_BAD_REQUEST, _("Field needs a string: object"))
    if object_type.startswith("_") or subcommand.startswith("_"):
        return error_result(HTTP_NOT_FOUND, _("Unknown command."))

    # The sub type: from the object if there is one, else (add) from
    # the request.
    sub_type_attribute = mgmt1.sub_types.get(object_type)
    sub_type = None
    if sub_type_attribute:
        sub_type = body.get(sub_type_attribute)
        if sub_type is not None and not isinstance(sub_type, str):
            msg = _("Field needs a string: {name}")
            msg = msg.format(name=sub_type_attribute)
            return error_result(HTTP_BAD_REQUEST, msg)

    # Throw away objects of an older command, like mgmtd.
    cache.clear(object_type=object_type, keep_func_caches=True)

    lookup = None
    if object_identifier and not (object_type == "token"
                                and subcommand in ("add", "del")):
        lookup_args = {'object_identifier': object_identifier}
        if sub_type:
            lookup_args[sub_type_attribute] = sub_type
        lookup = mgmt1.resolve_command_object(object_type, subcommand,
                                            lookup_args, object_type)
        if lookup['error'] is not None:
            return error_result(HTTP_FAILED, lookup['error'])
        o = lookup['object']
        if o is not None and lookup['status'] == "exists":
            object_sub_type = o.get_sub_type()
            if object_sub_type:
                sub_type = object_sub_type

    # Open for REST?
    mod_name, entry = schema.get_help_entry(object_type, sub_type,
                                        subcommand, help_map=help_map)
    if entry is None or not schema.is_rest_command(object_type, mod_name,
                                                subcommand,
                                                help_map=help_map):
        msg = _("Unknown command: {type} {command}")
        msg = msg.format(type=object_type, command=subcommand)
        return error_result(HTTP_NOT_FOUND, msg)
    gives_data = schema.is_rest_data(object_type, mod_name, subcommand,
                                    help_map=help_map)

    # The arguments.
    extra_fields = ()
    if sub_type_attribute and subcommand == "add":
        extra_fields = (sub_type_attribute,)
    try:
        syntax = schema.parse_syntax(entry['cmd'])
        object_identifier, \
        command_args = schema.build_command_args(syntax, body,
                                            extra_fields=extra_fields)
        schema.check_ovals(entry, command_args)
    except schema.RestBadRequest as e:
        return error_result(HTTP_BAD_REQUEST, str(e))

    command_type = object_type
    command = subcommand
    if object_type == "token" and subcommand in ("add", "del"):
        try:
            command_type, \
            command, \
            object_identifier = map_token_command(subcommand,
                                                object_identifier,
                                                command_args)
        except schema.RestBadRequest as e:
            return error_result(HTTP_BAD_REQUEST, str(e))
        lookup = None
    if object_identifier is not None:
        command_args['object_identifier'] = object_identifier
    if lookup is None:
        lookup = mgmt1.resolve_command_object(command_type, command,
                                            command_args, command_type)
        if lookup['error'] is not None:
            return error_result(HTTP_FAILED, lookup['error'])
    o = lookup['object']
    object_status = lookup['status']
    if object_status == "failure":
        return error_result(HTTP_FAILED, lookup['response'])
    # show of one object is its config, a text. The rows of the table
    # are data (cli.show_objects()).
    if subcommand == "show" and object_status == "exists":
        gives_data = False

    command_sub_type = sub_type
    if command_type != object_type:
        command_sub_type = None
    command_entry = mgmt1.lookup_command(command_type, command_sub_type,
                                        object_status, command)
    command_method = None
    if command_entry is not None:
        method = command_entry['method']
        if isinstance(method, str):
            command_method = getattr(o, method, None)
        else:
            command_method = method
    if not command_method:
        if mgmt1.command_status_known(command_type, command_sub_type,
                                    object_status):
            msg = _("Unknown object: {object}")
            msg = msg.format(object=object_identifier)
        else:
            msg = _("Unknown command: {type} {command}")
            msg = msg.format(type=object_type, command=subcommand)
        return error_result(HTTP_NOT_FOUND, msg)

    reason = check_master()
    if reason is not None:
        return error_result(HTTP_UNAVAILABLE, reason)

    # Set for every command: there is nobody to answer "Are you sure?".
    command_args['force'] = True
    command_args['verbose_level'] = 0
    command_args['_caller'] = "CLIENT"
    # No QR code of a new token (user add, add_token): it is made for a
    # terminal. A command without the argument does not get it.
    command_args['gen_qrcode'] = False
    args, opt_args = mgmt1.get_command_args(command, object_status,
                                            object_identifier)
    try:
        method_args = mgmt1.get_method_args(command_args, args,
                                        command_entry['args'],
                                        opt_args,
                                        command_entry['oargs'],
                                        command_entry['dargs'])
    except Exception as e:
        return error_result(HTTP_BAD_REQUEST, str(e))
    # A command that gives data: its list, not the text of it. Only
    # for the method, the job stays "CLIENT" (see RestDataCallback).
    # Set here: get_method_args() lets no request ask for "API".
    if gives_data:
        method_args['_caller'] = "API"

    job_name = f"rest: {command_type} {command}"
    if lookup['name']:
        job_name = f"{job_name} {lookup['name']}"

    # A command mgmtd runs without a job. It gets no callback.
    if 'job_type' in command_entry and command_entry['job_type'] is None:
        try:
            response = command_method(**method_args)
        except Exception as e:
            config.raise_exception()
            msg = _("Failed to run command: {error}")
            msg = msg.format(error=e)
            return error_result(HTTP_FAILED, msg)
        data = None
        if gives_data and isinstance(response, (list, tuple)):
            data = list(response)
            response = "\n".join(str(x) for x in response)
        if response is None or response is True:
            response = ""
        if not isinstance(response, str):
            response = pprint.pformat(response)
        return result(HTTP_OK, True, output=response, data=data)

    return run_job(job_name, command_method, method_args, token=token,
                gives_data=gives_data)

def run_job(job_name, command_method, method_args, token=None,
    gives_data=False):
    """ Run a command as a job, here and now. """
    callback_class = RestCallback
    if gives_data:
        callback_class = RestDataCallback
        command_method = data_method(command_method)
    job = OTPmeJob(name=job_name,
                target_method=command_method,
                args=method_args,
                thread=False,
                process=False,
                lock_wait_timeout=config.lock_wait_timeout,
                _caller="CLIENT",
                callback_class=callback_class)
    # No failover while the job runs, like for the jobs of mgmtd.
    auth_token = "API"
    if token is not None:
        auth_token = token.rel_path
    multiprocessing.add_master_failover_blocker(job_name,
                                            blocker_id=job.uuid,
                                            auth_token=auth_token,
                                            pid=os.getpid())
    try:
        status, message = job.start()
        if job.objects_written.value:
            config.update_data_revision()
    finally:
        multiprocessing.del_master_failover_blocker(job.uuid)
        job.objects_written.close()
    callback = job.callback
    if callback.question is not None:
        msg = _("The command asked something, which the REST API cannot answer: {question}")
        msg = msg.format(question=callback.question)
        return result(HTTP_CONFLICT, False,
                    output=get_output(callback, False, None),
                    error=msg)
    output = get_output(callback, status, message)
    if status:
        data = None
        if gives_data:
            data = callback.data
            if data is None:
                data = []
        return result(HTTP_OK, True, output=output, data=data)
    return result(HTTP_FAILED, False, output=output)

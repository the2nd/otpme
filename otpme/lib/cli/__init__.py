# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import sys
import pprint
import base64
import inspect
from functools import wraps
from binaryornot.check import is_binary

#from prettytable import ALL
from prettytable import FRAME
from prettytable import NONE
from prettytable import PrettyTable

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import help
from otpme.lib import stuff
from otpme.lib import config
#from otpme.lib.messages import message
from otpme.lib.messages import error_message
from otpme.lib.cache import object_list_cache

from otpme.lib.exceptions import *

default_callback = config.get_callback()

object_register = {}

REGISTER_BEFORE = []
REGISTER_AFTER = []

# Protocol modules to register.
modules = [
            #'otpme.lib.cli.__init__',
            'otpme.lib.cli.user',
            'otpme.lib.cli.accessgroup',
            'otpme.lib.cli.ca',
            'otpme.lib.cli.client',
            'otpme.lib.cli.dictionary',
            'otpme.lib.cli.group',
            'otpme.lib.cli.host',
            'otpme.lib.cli.node',
            'otpme.lib.cli.device',
            'otpme.lib.cli.policy',
            'otpme.lib.cli.realm',
            'otpme.lib.cli.resolver',
            'otpme.lib.cli.role',
            'otpme.lib.cli.script',
            'otpme.lib.cli.site',
            'otpme.lib.cli.token',
            'otpme.lib.cli.unit',
            'otpme.lib.cli.user',
            'otpme.lib.cli.share',
            'otpme.lib.cli.pool',
            'otpme.lib.cli.scope',
            'otpme.lib.cli.vlan',
            'otpme.lib.cli.aclgroup',
            'otpme.lib.cli.swbundle',
            'otpme.lib.cli.otpme_password',
            'otpme.lib.cli.job',
            'otpme.lib.classes',
        ]

def register():
    """ Register cli modules. """
    from otpme.lib.register import _register_modules
    _register_modules(modules)

def check_special_object(object_type, object_name):
    # Check if the current object is a base object.
    base_object = False
    internal_object = False
    if object_type in config.internal_objects:
        if object_name in config.internal_objects[object_type]:
            internal_object = True
    if object_type in config.base_objects:
        if object_name in config.base_objects[object_type]:
            base_object = True
    return base_object, internal_object

def check_rapi_opts():
    """ Decorator to check CLI opts passed to method. """
    def wrapper(f):
        @wraps(f)
        def wrapped(self, *f_args, **f_kwargs):
            func_name = f.__name__
            try:
                callback = f_kwargs['callback']
            except Exception:
                callback = default_callback
            try:
                _caller = f_kwargs['_caller']
            except Exception:
                _caller = "API"

            if _caller != "API":
                commands = self.__class__.commands
                # Find command that maps to this method.
                for x in commands:
                    if config.server_protocol in commands[x]:
                        proto_key = config.server_protocol
                    else:
                        proto_key = "default"
                    for s in commands[x][proto_key]:
                        method = commands[x][proto_key][s]['method']
                        if method != func_name:
                            continue
                        command = x
                        break
                if _caller == "CLIENT":
                    # Get help dict of the command.
                    help_dict = help.get_cmd_help(self.type)
                    try:
                        ovals = help_dict[command]['ovals']
                    except Exception:
                        ovals = []
                elif _caller == "RAPI":
                    try:
                        exists_ovals = commands[command]['exist']
                    except Exception:
                        exists_ovals = []
                    try:
                        missing_ovals = commands[command]['missing']
                    except Exception:
                        missing_ovals = []
                    ovals = set(exists_ovals + missing_ovals)
                else:
                    msg = _("Unknown <_caller>: {_caller}")
                    msg = msg.format(_caller=_caller)
                    return callback.error(msg)
                # Get argument position.
                argspec = inspect.getfullargspec(f)
                for x_attr in ovals:
                    valid_values = ovals[x_attr]
                    # Try to get arg by index or from kwargs.
                    try:
                        x_index = argspec.args.index(x_attr)
                        x_val = f_args[x_index]
                    except Exception:
                        x_val = f_kwargs[x_attr]
                    # Make sure a valid value is passed.
                    if x_val in valid_values:
                        continue
                    msg = _("Invalid argument value: {x_attr}: {x_val}")
                    msg = msg.format(x_attr=x_attr, x_val=x_val)
                    return callback.error(msg)
            # Call given class method.
            result = f(self, *f_args, **f_kwargs)
            return result
        return wrapped
    return wrapper

def register_cli(name, table_headers, row_getter, write_acls=None, read_acls=None,
    id_attr=None, search_regex_getter=None, sort_by="full_oid",
    search_attribute=None, return_attributes=None, max_len=None,
    optional_fields=None):
    """ Register stuff for CLI output commands.

    <table_headers> are the columns the row getter builds, in the order
    it builds them. <optional_fields> names those of them that are not
    shown unless they are asked for, with "--fields +<name>" or by
    naming them in "--fields". A column that costs a query per object
    and is of interest now and then belongs there: the table stays
    readable and the query is not paid by everybody.
    """
    if write_acls is None:
        write_acls = []
    if read_acls is None:
        read_acls = []
    if optional_fields is None:
        optional_fields = []
    global object_register
    if name in object_register:
        msg = _("CLI already registered: {name}")
        msg = msg.format(name=name)
        raise OTPmeException(msg)
    object_register[name] = {}
    object_register[name]['sort_by'] = sort_by
    object_register[name]['write_acls'] = write_acls
    object_register[name]['read_acls'] = read_acls
    object_register[name]['row_getter'] = row_getter
    object_register[name]['table_headers'] = table_headers
    object_register[name]['optional_fields'] = optional_fields
    if id_attr is not None:
        object_register[name]['id_attr'] = id_attr
    if search_regex_getter is not None:
        object_register[name]['search_regex_getter'] = search_regex_getter
    if search_attribute is not None:
        object_register[name]['search_attribute'] = search_attribute
    if return_attributes is not None:
        object_register[name]['return_attributes'] = return_attributes
    if max_len is not None:
        object_register[name]['max_len'] = max_len

def show_getter(object_type):
    """ Show function getter. """
    def show_x(*args, **kwargs):
        return show_objects(object_type, *args, **kwargs)
    return show_x

def list_getter(object_type):
    """ List function getter. """
    def list_x(*args, **kwargs):
        return list_objects(object_type, *args, **kwargs)
    return list_x

class HiddenValue(str):
    """ A cell of a row the token may not see: "-" in the table, None in
    the data of show_objects(). """
    pass

# Row getters append this for a cell the token may not see.
HIDDEN = HiddenValue("-")

class ListValue(str):
    """ The values of one cell of a row: a line each in the table, a
    list in the data of show_objects(). """
    def __new__(cls, values):
        values = list(values)
        obj = super().__new__(cls, "\n".join(str(x) for x in values))
        obj.values = values
        return obj

    def __getnewargs__(self):
        """ A copy is made from the values. By default str gives its text
        to __new__(), which took it for a list and made a line of each
        character. Older versions of PrettyTable (seen up to 3.12) copy
        the rows they print. """
        return (self.values,)

def cell_value(value):
    """ A cell of a row, for the data of show_objects(). """
    if isinstance(value, HiddenValue):
        return None
    if isinstance(value, ListValue):
        return [str(x) for x in value.values]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)

def get_unit_string(unit_uuid):
    """ Get unit string of objects unit. """
    from otpme.lib import backend
    return_attrs = ['path', 'enabled']
    result = backend.search(object_type="unit",
                        attribute="uuid",
                        value=unit_uuid,
                        return_attributes=return_attrs)
    unit_path = result[unit_uuid]['path']
    unit_enabled = result[unit_uuid]['enabled'][0]
    unit_path = "/".join(unit_path.split("/")[3:])
    unit_status_string = ""
    if not unit_enabled:
        unit_status_string = " (D)"
    unit_string = f"{unit_path}{unit_status_string}"
    return unit_string

def get_policies_string(object_type, object_uuid, max_policies=None):
    """ Get policies string of objects policies. """
    from otpme.lib import backend
    if not isinstance(max_policies, int):
        msg = _("Max policies must be a int.")
        raise OTPmeJobException(msg)
    return_attrs = ['name', 'enabled', 'rel_path']
    policies_count, \
    policies_result = backend.search(object_type="policy",
                            attribute="uuid",
                            value="*",
                            join_object_type=object_type,
                            join_search_attr="uuid",
                            join_search_val=object_uuid,
                            join_attribute="policy",
                            order_by="rel_path",
                            return_query_count=True,
                            max_results=max_policies,
                            return_attributes=return_attrs)
    policies_strings = []
    for policy_uuid in policies_result:
        policy_name = policies_result[policy_uuid]['name']
        policy_enabled = policies_result[policy_uuid]['enabled'][0]
        policy_status_string = ""
        if not policy_enabled:
            policy_status_string = " (D)"
        policy_string = f"{policy_name}{policy_status_string}"
        policies_strings.append(policy_string)
        if max_policies is None:
            continue
        processed_policies = len(policies_strings)
        if processed_policies == max_policies:
            if processed_policies < policies_count:
                x = _("({processed_policies} of {policies_count} policies total)")
                x = x.format(processed_policies=processed_policies, policies_count=policies_count)
                policies_strings.append(x)
                break
    policies_string = ListValue(policies_strings)
    return policies_string

def get_auth_script_string(script_uuid):
    """ Get auth-script string of objects auth-script. """
    from otpme.lib import backend
    script_status = ""
    return_attributes = ['enabled', 'rel_path']
    result = backend.search(object_type="script",
                            attribute="uuid",
                            value=script_uuid,
                            return_attributes=return_attributes)
    if not result:
        msg = _("Unknown auth script.")
        raise UnknownObject(msg)
    script_rel_path = result[script_uuid]['rel_path']
    try:
        script_enabled = result[script_uuid]['enabled'][0]
    except Exception:
        script_enabled = False
    if not script_enabled:
        script_status = " (D)"
    auth_script_string = f"{script_rel_path}{script_status}"
    return auth_script_string

def get_console_echo(fd=sys.stdin.fileno()):
    """ Get console echo status. """
    import termios

    lflag = termios.tcgetattr(fd)[3]

    if str(termios.ECHO) in str(lflag):
        return True
    return False

def console_echo(enabled, fd=sys.stdin.fileno()):
    """ Configure console echo. """
    import termios

    iflag, \
    oflag, \
    cflag, \
    lflag, \
    ispeed, \
    ospeed, \
    cc = termios.tcgetattr(fd)

    if enabled:
        lflag |= termios.ECHO
    else:
        lflag  &= ~termios.ECHO

    new_attr = [iflag, oflag, cflag, lflag, ispeed, ospeed, cc]
    termios.tcsetattr(fd, termios.TCSANOW, new_attr)

def user_input(prompt, prefill=""):
    """
    Read user input from stdin.
    """
    import readline
    old_echo_status = get_console_echo()
    if not old_echo_status:
        console_echo(True)
    readline.set_startup_hook(lambda: readline.insert_text(prefill))
    try:
        return str(input(prompt))
    except Exception:
        raise
    finally:
        if not old_echo_status:
            console_echo(old_echo_status)
        readline.set_startup_hook()

def read_pass(prompt='Password: '):
    """
    Read password from stdin.

    @oarg:prompt:str Password prompt.

    @example:
        input = read_pass(prompt="OTP: ")
    """
    import getpass
    try:
        return str(getpass.getpass(prompt))
    except Exception:
        raise

def get_password(prompt='Password: ', min_len=8):
    """
    Ask user for password.

    Ask user for a new password and to repeat it until the first password
    input matches the second one.

    @oarg:prompt:str Password prompt.
    @oarg:min_len:int Require password with minimum length.

    @example:
        input = get_password(prompt="Passphrase: ")
    """
    password1 = True
    password2 = False
    while True:
        password1 = read_pass(prompt)
        if len(password1) < min_len:
            msg = _("Password too short. (min. {min_len} chars)")
            msg = msg.format(min_len=min_len)
            error_message(msg)
            continue
        password2 = read_pass('Confirm password: ')
        if password1 != password2:
            error_message('Passwords do not match.')
            continue
        break
    new_password = password1
    del(password1)
    del(password2)
    return new_password

def get_opts(command_syntax, command_line, command_args=None,
    ignore_unknown_opts=False):
    """
    Parse given command line and get opts from it.
    """
    if command_args is None:
        command_args = {}
    cmd_opts = {}
    cmd_opt_opts = {}
    cmd_paras = {}
    cmd_opt_paras = {}
    cmd_key_val_paras = {}
    object_cmd = False
    object_required = False
    multiple_objects = False

    def check_string(x, start_chars, end_chars=None):
        if not x.startswith(start_chars):
            msg = _("String does not start with: {start_chars}")
            msg = msg.format(start_chars=start_chars)
            raise OTPmeException(msg)
        if end_chars and not x.endswith(end_chars):
            msg = _("String does not end with: {end_chars}")
            msg = msg.format(end_chars=end_chars)
            raise OTPmeException(msg)
        start_chars_len = len(start_chars)
        if end_chars:
            end_chars_len = len(end_chars)
            x = x[start_chars_len:-end_chars_len]
        else:
            x = x[start_chars_len:]
        return x

    def check_required_opt(x):
        result = check_string(x, "::", "::")
        return result

    def check_optional_opt(x):
        try:
            check_required_opt(x)
        except Exception:
            pass
        result = check_string(x, ":", ":")
        return result

    def check_list_opt(x):
        result = check_string(x, "[", "]")
        return result

    def check_dict_opt(x):
        result = check_string(x, "{", "}")
        return result

    def check_multi_opt(x):
        result = check_string(x, "+", "+")
        return result

    def check_string_opt(x):
        result = check_string(x, '"', '"')
        return result

    # A command without options and objects. What it answers is what
    # every other template answers without them: no object, and the
    # command args as they came. None for both made the object list
    # [None] for mgmtd (otpme-inventory systems) and lost the args.
    if not command_syntax:
        return False, False, [], command_args

    para_count = 0
    cmd_list = command_syntax.split(" ")
    while len(cmd_list) > 0:
        cmd_part = cmd_list.pop(0)

        # Check for option.
        try:
            check_string(cmd_part, "-")
            found_option = True
        except Exception:
            found_option = False

        if found_option:
            opt = cmd_part

            val_type = None
            multi_opt = False
            val = cmd_list.pop(0)
            required_opt = False
            optional_opt = False
            try:
                val = check_required_opt(val)
                required_opt = True
            except Exception:
                pass
            try:
                val = check_optional_opt(val)
                optional_opt = True
            except Exception:
                pass
            try:
                val = check_multi_opt(val)
                multi_opt = True
            except Exception:
                pass
            try:
                val = check_list_opt(val)
                val_type = list
            except Exception:
                pass
            try:
                val = check_dict_opt(val)
                val_type = dict
            except Exception:
                pass
            # A name, a text or a secret: taken as it is, not made an
            # int, a bool or None by string_to_type() ("0123" stays
            # "0123", "None" stays "None").
            try:
                val = check_string_opt(val)
                val_type = str
            except Exception:
                pass

            # Check for file.
            try:
                val = check_string(val, "file:")
                found_file_opt = True
            except Exception:
                found_file_opt = False

            if required_opt:
                #cmd_list.pop(0)
                cmd_opts[opt] = {
                                'type'  : val_type,
                                'value' : val,
                                'multi' : multi_opt,
                                'file'  : found_file_opt,
                                }

            if optional_opt:
                #cmd_list.pop(0)
                cmd_opt_opts[opt] = {
                                    'type'  : val_type,
                                    'value' : val,
                                    'multi' : multi_opt,
                                    'file'  : found_file_opt,
                                    }
            continue

        # Check for key=value parameter.
        if "=" in cmd_part:
            key_name = cmd_part.split("=")[0]
            val_name = cmd_part.split("=")[1]
            cmd_key_val_paras[para_count] = (key_name, val_name)
            para_count += 1
            #cmd_list.pop(0)
            continue

        # Check for required parameter/object.
        para = cmd_part
        try:
            para = check_string(para, "<", ">")
            found_required_string = True
        except Exception:
            found_required_string = False

        # Check for optional_opt parameter/object.
        #
        # Not on something that came out of "<>": an optional parameter
        # is written "[name]" and a required one "<name>", so brackets
        # inside "<[name]>" are not that -- they say the parameter is a
        # list, and stripping them here took the list away before
        # check_list_opt() below could see it.
        found_optional_string = False
        if not found_required_string:
            try:
                para = check_string(para, "[", "]")
                found_optional_string = True
            except Exception:
                found_optional_string = False

        # Check for file.
        try:
            para = check_string(para, "file:")
            file_para_found = True
        except Exception:
            file_para_found = False

        # Check if we got an object command line.
        try:
            para = check_string(para, "|object|")
            found_object_string = True
            object_cmd = True
        except Exception:
            # Check if we got an multi object command line.
            try:
                para = check_string(para, "|objects|")
                found_object_string = True
                multiple_objects = True
                object_cmd = True
            except Exception:
                found_object_string = False

        if found_required_string:
            if found_object_string:
                object_required = True
            else:
                cmd_paras[para_count] = {}
                cmd_paras[para_count]['para'] = para
                cmd_paras[para_count]['file'] = file_para_found
                para_count += 1
            #cmd_list.pop(0)
            continue

        if found_optional_string:
            if not found_object_string:
                cmd_opt_paras[para_count] = {}
                cmd_opt_paras[para_count]['para'] = para
                cmd_opt_paras[para_count]['file'] = file_para_found
                para_count += 1
            #cmd_list.pop(0)
            continue

        msg = _("Unknown parameter in command template: {para}")
        msg = msg.format(para=para)
        raise OTPmeException(msg)

    objects = []
    para_count = 0
    found_multi_opts = {}
    found_end_of_opts = False
    while len(command_line) > 0:
        opt = None
        opt_var = None
        opt_val = None
        para_var = None
        para_val = None
        key_name = None
        val_name = None
        check_for_otpme_opts = False
        # Dont check for otpme options after a "--"
        # on cli. (e.g. agent_script --gpg-smartcard)
        if command_line[0] == "--":
            found_end_of_opts = True
            command_line.pop(0)
            continue
        # A lone "-" is no option but stdin/stdout, e.g. the outfile of
        # otpme-tool decrypt. It was refused as "Unknown option: -".
        if command_line[0].startswith('-') and command_line[0] != "-":
            check_for_otpme_opts = True
        if found_end_of_opts:
            check_for_otpme_opts = False
        if check_for_otpme_opts:
            if command_line[0] in cmd_opts:
                #opt = cmd_opts[command_line[0]]
                opt = cmd_opts.pop(command_line[0])
            if command_line[0] in cmd_opt_opts:
                #opt = cmd_opt_opts[command_line[0]]
                opt = cmd_opt_opts.pop(command_line[0])
            if not opt:
                if command_line[0] in found_multi_opts:
                    opt = found_multi_opts[command_line[0]]
            if opt:
                var = opt['value']
                var_type = opt['type']
                multi_opt = opt['multi']
                file_opt = opt['file']
                if multi_opt:
                    found_multi_opts[command_line[0]] = opt
                if "=" in var:
                    opt_var = var.split("=")[0]
                    opt_val = var.split("=")[1]
                    opt_val = stuff.string_to_type(opt_val)
                    #if opt_val == "True":
                    #    opt_val = True
                    #elif opt_val == "False":
                    #    opt_val = False
                    #elif opt_val == "None":
                    #    opt_val = None
                    if multi_opt:
                        try:
                            opt_val_list = command_args[opt_var]
                        except Exception:
                            opt_val_list = []
                        opt_val_list.append(opt_val)
                        command_args[opt_var] = opt_val_list
                    else:
                        command_args[opt_var] = opt_val
                    command_line.pop(0)
                else:
                    if len(command_line) < 2:
                        msg = _("Option requires value: {option}")
                        msg = msg.format(option=command_line[0])
                        raise OTPmeException(msg)
                    opt_var = opt['value']
                    var_type = opt['type']
                    file_opt = opt['file']
                    command_line.pop(0)
                    opt_val = command_line[0]
                    if var_type == list:
                        opt_val = opt_val.split(",")
                    elif var_type == dict:
                        args_dict = {}
                        args_list = opt_val.split(",")
                        for x in args_list:
                            arg = x.split("=")[0]
                            val = x.split("=")[1]
                            args_dict[arg] = val
                        opt_val = args_dict
                    elif var_type == str:
                        opt_val = str(opt_val)
                    elif file_opt:
                        file_is_binary = is_binary(opt_val)
                        if file_is_binary:
                            fd = open(opt_val, "rb")
                        else:
                            fd = open(opt_val, "r")
                        try:
                            file_content = fd.read()
                        finally:
                            fd.close()
                        if file_is_binary:
                            file_content = base64.b64encode(file_content)
                            file_content = file_content.decode()
                        opt_val = file_content
                    else:
                        opt_val = stuff.string_to_type(opt_val)

                    if multi_opt:
                        try:
                            opt_val_list = command_args[opt_var]
                        except Exception:
                            opt_val_list = []
                        opt_val_list.append(opt_val)
                        command_args[opt_var] = opt_val_list
                    else:
                        command_args[opt_var] = opt_val
                    command_line.pop(0)
            else:
                if command_line[0] == "-h":
                    raise Exception("help")
                else:
                    if not ignore_unknown_opts:
                        msg = _("Unknown option: {option}")
                        msg = msg.format(option=command_line[0])
                        raise Exception(msg)
                    command_line.pop(0)
        else:
            # If this command needs an object and we do not have one yet
            # set it from the first parameter.
            if object_cmd and not objects and para_count == 0:
                if multiple_objects:
                    objects = command_line
                    break
                else:
                    objects = command_line[0]
                command_line.pop(0)
            else:
                para_is_file = False
                if para_count in cmd_paras:
                    para_var = cmd_paras[para_count]['para']
                    para_is_file = cmd_paras[para_count]['file']
                    cmd_paras.pop(para_count)
                elif para_count in cmd_opt_paras:
                    para_var = cmd_opt_paras[para_count]['para']
                    para_is_file = cmd_opt_paras[para_count]['file']
                elif para_count in cmd_key_val_paras:
                    key_name = cmd_key_val_paras[para_count][0]
                    key_name = key_name.replace("<", "").replace(">", "")
                    val_optional = True
                    try:
                        val_name = cmd_key_val_paras[para_count][1]
                        if val_name.startswith("<"):
                            val_optional = False
                            val_name = val_name.replace("<", "").replace(">", "")
                        elif val_name.startswith("["):
                            val_name = val_name.replace("[", "").replace("]", "")
                    except Exception:
                        pass

                if not para_var and not key_name:
                    if not ignore_unknown_opts:
                        msg = _("Unknown parameter: {parameter}")
                        msg = msg.format(parameter=command_line[0])
                        raise OTPmeException(msg)

                if para_var:
                    if para_is_file:
                        para_file = command_line[0]
                        file_is_binary = is_binary(para_file)
                        if file_is_binary:
                            fd = open(para_file, "rb")
                        else:
                            fd = open(para_file, "r")
                        try:
                            para_val = fd.read()
                        finally:
                            fd.close()
                        if file_is_binary:
                            para_val = base64.b64encode(para_val)
                            para_val = para_val.decode()
                    else:
                        para_val = command_line[0]
                    var_type = None
                    try:
                        para_var = check_list_opt(para_var)
                        var_type = list
                    except Exception:
                        pass
                    try:
                        para_var = check_dict_opt(para_var)
                        var_type = dict
                    except Exception:
                        pass
                    try:
                        para_var = check_string_opt(para_var)
                        var_type = str
                    except Exception:
                        pass
                    if var_type == list:
                        para_val = para_val.split(",")
                    elif var_type == dict:
                        args_dict = {}
                        args_list = para_val.split(",")
                        for x in args_list:
                            arg = x.split("=")[0]
                            val = x.split("=")[1]
                            val = stuff.string_to_type(val)
                            args_dict[arg] = val
                        para_val = args_dict
                    elif var_type == str:
                        # After "--" the rest of the line is one value
                        # (the options of a script), quoted or not:
                        # below the line is emptied, a word left out
                        # here would be lost without a word.
                        if found_end_of_opts:
                            para_val = " ".join(command_line)
                        else:
                            para_val = str(para_val)
                    else:
                        if found_end_of_opts:
                            para_val = " ".join(command_line)
                        else:
                            para_val = stuff.string_to_type(para_val)
                    command_args[para_var] = para_val
                    if found_end_of_opts:
                        command_line = []
                    else:
                        command_line.pop(0)
                elif key_name:
                    if "=" in command_line[0]:
                        if not val_name:
                            msg = _("Unknown key/val parameter: {parameter}")
                            msg = msg.format(parameter=command_line[0])
                            raise OTPmeException(msg)
                        # Only at the first "=": a value can hold one,
                        # a DN always does (seeAlso=cn=x,dc=example,dc=org).
                        key_val, val_val = command_line[0].split("=", 1)
                        val_val = stuff.string_to_type(val_val)
                        command_args[key_name] = key_val
                        command_args[val_name] = val_val
                    else:
                        key_val = command_line[0]
                        if not val_optional:
                            msg = _("Missing value for key: {key_val}")
                            msg = msg.format(key_val=key_val)
                            raise OTPmeException(msg)
                        command_args[key_name] = key_val
                    command_line.pop(0)

                para_count += 1

    # Make sure we got all required options.
    if len(cmd_opts) > 0:
        msg = _("Command incomplete: Missing options: {options}")
        msg = msg.format(options=', '.join(cmd_opts))
        raise OTPmeException(msg)
    # Make sure we got all required parameters.
    if len(cmd_paras) > 0:
        msg = _("Command incomplete.")
        raise OTPmeException(msg)

    return object_cmd, object_required, objects, command_args

class ACLChecker(object):
    def __init__(self, acls=None):
        self.acls = acls
    def check_acl(self, acl):
        if config.auth_token:
            if config.auth_token.is_admin():
                return True
            return self._check_acl(acl)
        if config.use_api:
            return True
        if not self.acls:
            return False
        return self._check_acl(acl)

    def _check_acl(self, acl):
        if acl in self.acls:
            return True
        if "all" in self.acls:
            return True
        from otpme.lib import otpme_acl
        _acl = otpme_acl.decode(acl)
        # Check for ACL and (sub)-values.
        value_check = None
        if _acl._value:
            value_check = f"{_acl.name}:{_acl._value}"
        sub_value_check = None
        if _acl._sub_value:
            sub_value_check = f"{_acl.name}:{_acl._value}:{_acl._sub_value}"
        if value_check:
            if value_check in self.acls:
                return True
        if sub_value_check:
            if sub_value_check in self.acls:
                return True
        # For "view" ACLs we have to check "view_all" too.
        if _acl.id.startswith("view:"):
            if "view" in self.acls:
                return True
            if "view_all" in self.acls:
                return True
            value_check = None
            if _acl._value:
                value_check = f"view_all:{_acl._value}"
            sub_value_check = None
            if _acl._sub_value:
                sub_value_check = f"view_all:{_acl._value}:{_acl._sub_value}"
            if value_check:
                if value_check in self.acls:
                    return True
            if sub_value_check:
                if sub_value_check in self.acls:
                    return True
        # For "view_all:" we have to check "view_all" too.
        if _acl.id.startswith("view_all:"):
            if "view_all" in self.acls:
                return True
        # For "view_public" we have to check "view_all" and "view" too.
        if _acl.id.startswith("view_public:"):
            # Check "view" ACLs.
            if "view" in self.acls:
                return True
            value_check = None
            if _acl._value:
                value_check = f"view:{_acl._value}"
            sub_value_check = None
            if _acl._sub_value:
                sub_value_check = f"view:{_acl._value}:{_acl._sub_value}"
            if value_check:
                if value_check in self.acls:
                    return True
            if sub_value_check:
                if sub_value_check in self.acls:
                    return True
            # Check "view_all" ACLs.
            if "view_all" in self.acls:
                return True
            value_check = None
            if _acl._value:
                value_check = f"view_all:{_acl._value}"
            sub_value_check = None
            if _acl._sub_value:
                sub_value_check = f"view_all:{_acl._value}:{_acl._sub_value}"
            if value_check:
                if value_check in self.acls:
                    return True
            if sub_value_check:
                if sub_value_check in self.acls:
                    return True
            # Check "view_public" ACLs.
            if "view_public" in self.acls:
                return True
            value_check = None
            if _acl._value:
                value_check = f"view_public:{_acl._value}"
            sub_value_check = None
            if _acl._sub_value:
                sub_value_check = f"view_public:{_acl._value}:{_acl._sub_value}"
            if value_check:
                if value_check in self.acls:
                    return True
            if sub_value_check:
                if sub_value_check in self.acls:
                    return True
        return False

def get_unit_filter(search_regex, realm=None, site=None):
    """ Get the unit a search path asks for.

    A path that ends with a slash asks for the objects of that unit, not
    for an object whose name is the path: "/realm/site/unit/" or just
    "unit/". Returns the units UUID, or None when the path names no unit
    (e.g. "/realm/site/"). Everything else returns False, meaning the
    value is an ordinary search regex.

    The unit index attribute holds the UUID of the unit an object sits
    in directly, so the result is that unit alone. Sub units are their
    own units.
    """
    from otpme.lib import backend
    if not isinstance(search_regex, str):
        return False
    if not search_regex.endswith("/"):
        return False
    path_parts = search_regex.strip("/").split("/")
    if search_regex.startswith("/"):
        # Realm and site are already decided by the daemon we talk to.
        path_parts = path_parts[2:]
    unit_path = "/".join(path_parts)
    if not unit_path:
        return None
    if realm is None:
        realm = config.realm
    if site is None:
        site = config.site
    result = backend.search(object_type="unit",
                            attribute="rel_path",
                            value=unit_path,
                            realm=realm,
                            site=site,
                            return_type="uuid")
    if not result:
        msg = _("Unknown unit: {unit_path}")
        msg = msg.format(unit_path=unit_path)
        raise OTPmeException(msg)
    return result[0]

def show_objects(object_type, realm=None, site=None, search_regex=None,
    sort_by=None, reverse=False, max_len=None, id_attr=None, output_fields=None,
    border=True, header=True, csv=False, csv_sep=";", show_all=False, _caller="API",
    verify_acls=None, show_templates=False, as_table=False,
    callback=default_callback, **kwargs):
    """ Generate table to show <object_type> on terminal.

    With _caller="API" the rows come back as data: a dict a row, its
    keys the column headers, a list for a cell of more values and None
    for one the token may not see (HIDDEN, ListValue). What the table
    says under it goes to the callback. as_table=True: the table as
    text, for "API" callers that show it in their own output.
    """
    if output_fields is None:
        output_fields = []
    from otpme.lib import backend
    search_attribute="name"

    if realm is None:
        realm = config.realm
    if site is None:
        site = config.site

    if max_len is not None:
        try:
            max_len = int(max_len)
        except Exception:
            msg = _("<max_len> must be <int>.")
            raise OTPmeException(msg) from None

    write_acls = [
                "all",
                "edit",
                "edit:description",
                "assign:policy",
                "remove:policy",
                "enable:object",
                "disable:object",
                "enable:acl_inheritance",
                "disable:acl_inheritance",
                ]

    read_acls = [
                "view_public",
                "view:status",
                "view:policies",
                "view:acl_inheritance",
                "view:description",
            ]

    # Get object related sort by.
    if sort_by is None:
        try:
            sort_by = object_register[object_type]['sort_by']
        except Exception:
            sort_by = "full_oid"

    # Get object related max len.
    if max_len is None:
        try:
            max_len = object_register[object_type]['max_len']
        except Exception:
            pass

    # Make sure max rows is set.
    max_rows = max_len
    if max_rows is None:
        max_rows = 1024

    # Add object related ACLs to check for.
    write_acls = list(set(write_acls + list(object_register[object_type]['write_acls'])))
    read_acls = list(set(read_acls + list(object_register[object_type]['read_acls'])))
    # Get object related table columns/headers. All of them, in the
    # order the row getter writes them, and the ones that are shown
    # without being asked for.
    all_fields = list(object_register[object_type]['table_headers'])
    optional_fields = list(object_register[object_type]['optional_fields'])
    table_headers = [x for x in all_fields if x not in optional_fields]
    # Get function to handle object row data.
    row_getter = object_register[object_type]['row_getter']
    # Get ID attribute (e.g. rel_path for tokens).
    if id_attr is None:
        try:
            id_attr = object_register[object_type]['id_attr']
        except Exception:
            pass
    # Object related search attribute.
    try:
        search_attribute = object_register[object_type]['search_attribute']
    except Exception:
        pass
    # Object related return attribute.
    try:
        return_attributes = object_register[object_type]['return_attributes']
    except Exception:
        return_attributes = []
    # Default search regex getter.
    try:
        search_regex_getter = object_register[object_type]['search_regex_getter']
    except Exception:
        search_regex_getter = None
    # Get default search regex if none was given.
    if search_regex is None:
        if search_regex_getter:
            search_regex = search_regex_getter(show_all=show_all)
    # Check output fields format.
    try:
        if output_fields:
            output_fields = output_fields.split(",")
    except Exception:
        return callback.error("Wrong format of output fields.")

    # Use a list copy of output fields to prevent changing of given list.
    if output_fields:
        output_fields = list(output_fields)
    else:
        output_fields = list(table_headers)

    # Handle +/- and normal fields.
    add_field_cmd = False
    additional_fields = []
    normal_field_cmd = False
    x_output_fields = list(table_headers)
    field_syntax_err = "Cannot mix normal and +/- field commands."
    for f in list(output_fields):
        # An ldif: column is read from the index, and the photo of a
        # user is not in it: it is an object of its own, see
        # data_objects/photo.py. So the column was always empty, also
        # for a user with a photo. A picture in a table is no use anyway.
        if f.lstrip("+-").lower() == "ldif:jpegphoto":
            msg = _("The photo cannot be shown as a field. Use show_ldif with -a jpegPhoto, or dump_photo.")
            return callback.error(msg)
        if f.startswith("+") or f.startswith("-"):
            if normal_field_cmd:
                return callback.error(field_syntax_err)
            field_name = f[1:]
            add_field_cmd = True
            if f.startswith("+"):
                if field_name in x_output_fields:
                    continue
                # The same names as a plain list takes: a column, or an
                # LDIF attribute. Any other name was taken as an index
                # attribute and its raw value printed, without an ACL
                # (+token gave the member UUIDs of an access group), and
                # a typo gave an empty column instead of an error.
                if field_name not in all_fields \
                and not field_name.startswith("ldif:"):
                    msg = _("Unknown field: {field_name}")
                    msg = msg.format(field_name=field_name)
                    return callback.error(msg)
                x_output_fields.append(field_name)
                if field_name not in all_fields:
                    # Not a column of this object type, so nothing
                    # builds a value for it: the value is appended
                    # further down.
                    # FIXME: can we use extension.get_valid_attributes(object_type) to get all valid attributes????
                    additional_fields.append(field_name)
                continue
            if field_name in x_output_fields:
                x_output_fields.remove(field_name)
                continue
            if field_name in all_fields:
                # A column that is not shown anyway.
                continue
            msg = _("Unknown field: {field_name}")
            msg = msg.format(field_name=field_name)
            return callback.error(msg)
        if add_field_cmd:
            return callback.error(field_syntax_err)
        if f not in all_fields:
            if not f.startswith("ldif:"):
                msg = _("Unknown field: {field}")
                msg = msg.format(field=f)
                return callback.error(msg)
            # FIXME: can we use extension.get_valid_attributes(object_type) to get all valid attributes????
            additional_fields.append(f)
        normal_field_cmd = True

    # The row getter writes the values in the order the columns were
    # registered, so that is the order the headers have to be in. What
    # is no column of this object type comes after them, which is where
    # the value is appended further down. The reordering below turns
    # this into the order the fields were asked for.
    if add_field_cmd:
        wanted = x_output_fields
    else:
        wanted = output_fields
    table_headers = [x for x in all_fields if x in wanted]
    for x in wanted:
        if x in all_fields:
            continue
        if x in table_headers:
            continue
        table_headers.append(x)
    if add_field_cmd:
        output_fields = list(table_headers)

    # Add additional fields.
    return_attributes += additional_fields
    if id_attr is not None:
        #return_attributes.insert(0, id_attr)
        return_attributes.append(id_attr)

    # Remove duplicates and sort return attributes.
    return_attributes = list(set(return_attributes))

    # Make sure we know how to switch row values later.
    pos = 0
    row_switches = []
    if not add_field_cmd:
        for x in list(table_headers):
            if x in output_fields:
                continue
            table_headers.remove(x)
        for x in list(output_fields):
            if x in table_headers:
                old_pos = table_headers.index(x)
                if old_pos != pos:
                    row_switches.append((old_pos, pos))
                table_headers.remove(x)
            table_headers.insert(pos, x)
            pos += 1

    # Handle sorting by non-index fields (via prettytable).
    manual_sort = None
    if sort_by not in config.index_attributes:
        manual_sort = sort_by
        max_len = None
        sort_by = "full_oid"
        if manual_sort not in output_fields:
            msg = _("Sorting attribute must be in output fields: {manual_sort}")
            msg = msg.format(manual_sort=manual_sort)
            return callback.error(msg)
        msg = _("Sorting by non-index attribute may be slow. Continue? [y/n]: ")
        answer = callback.ask(msg)
        if answer.lower() != "y":
            return callback.abort()

    # We always query all units because they are hierarchic objects which is
    # not yet reprsented in the index DB.
    if object_type == "unit":
        max_len = None

    # A path that ends with a slash asks for the objects of that unit.
    unit_filter = get_unit_filter(search_regex, realm=realm, site=site)
    if unit_filter is not False:
        search_regex = None

    # By default we only show objects the user has edit permissions on.
    if search_regex is None:
        search_regex = "*"

    if show_all:
        show_only_editable_objects = False
    else:
        show_only_editable_objects = True

    # Handle end of line regex.
    if search_regex.endswith("$"):
        search_regex = search_regex[:-1]

    # The underlying SQLite query layer cannot bind non-ASCII text
    # parameters, so reject early with a readable error instead of
    # leaking a UnicodeEncodeError from the driver.
    try:
        search_regex.encode("ascii")
    except UnicodeEncodeError:
        msg = _("Search regex must contain ASCII characters only: {search_regex}")
        msg = msg.format(search_regex=search_regex)
        raise OTPmeException(msg) from None

    # Combine all ACLs to be checked.
    return_acls = None
    if verify_acls is None:
        verify_acls = write_acls + read_acls
        return_acls = list(verify_acls)

    # If we will show only objects the user has edit permissions on
    # we do not have to query for any "view-only" ACLs. This way the
    # query is faster and we can ensure that <max_len> works. If we
    # would query for all ACLs we could end up with less than <max_len>
    # results shown because the search would return <max_len> results
    # but we only show those with edit permissions.
    if show_only_editable_objects:
        verify_acls = write_acls

    # Admin user does not need ACL check.
    if config.auth_token:
        if config.auth_token.is_admin():
            verify_acls = None
            return_acls = None

    # In API mode without fake auth token we cannot verify ACLs.
    if config.use_api and not config.auth_token:
        verify_acls = None
        return_acls = None

    # Do not show template objects by default.
    search_attributes = {
                        search_attribute    : {'value':search_regex},
                        'template'          : {'value':show_templates},
                        }
    if unit_filter:
        search_attributes['unit'] = {'value':unit_filter}

    # Get objects based on search regex and ACLs assiged.
    object_count, result = backend.search(realm=realm,
                            site=site,
                            #attribute=search_attribute,
                            #value=search_regex,
                            attributes=search_attributes,
                            object_type=object_type,
                            order_by=sort_by,
                            reverse_order=reverse,
                            return_type="uuid",
                            max_results=max_len,
                            verify_acls=verify_acls,
                            return_acls=return_acls,
                            return_query_count=True,
                            return_attributes=return_attributes)

    object_acls = None
    if verify_acls:
        object_acls = result['matching_acls']
        result = result['objects']

    object_order = list(result)
    if verify_acls and show_only_editable_objects:
        for x in dict(result):
            found_edit_acl = False
            for acl in object_acls[x]:
                if acl in write_acls:
                    found_edit_acl = True
                    break
            if not found_edit_acl:
                # Skip objects without edit permissions.
                object_order.remove(x)
                result.pop(x)

    # Make sure our realm is listed first.
    if object_type == "realm":
        realm_oid = backend.get_oid(object_type="realm", uuid=config.realm_uuid)
        if realm_oid in object_order:
            object_order.remove(realm_oid)
            object_order.insert(0, realm_oid)

    # Define output table using prettytable.
    table = PrettyTable(table_headers,
                        header_style="title",
                        vrules=NONE,
                        hrules=FRAME)
    table.align = "l"
    table.padding_width = 0
    table.right_padding_width = 1

    if object_type == "unit":
        tree_level = 0
        prev_unit_uuid = None
        prev_unit_unit_uuid = None

    list_len = 0
    rows_list = []

    def get_acl_checker(acls):
        acl_checker = ACLChecker(acls)
        return acl_checker.check_acl

    # An LDIF attribute is shown as ldapd hands it out, see LDIFViewer.
    ldif_viewer = None
    ldif_acls = {}
    if additional_fields:
        from otpme.lib.classes.otpme_object import LDIFViewer
        ldif_viewer = LDIFViewer()
        if ldif_viewer.attribute_verifier is not None and object_order:
            # The ACLs as they are, it finds out what they grant. One
            # query for all objects.
            ldif_acls = backend.search(object_type=object_type,
                                    attribute="uuid",
                                    values=object_order,
                                    return_raw_acls=True,
                                    return_attributes=['read_oid'])['acls']

    rows = []
    if object_order:
        rows = row_getter(realm, site, object_order, result,
                            object_type=object_type,
                            acls=object_acls,
                            id_attr=id_attr,
                            table=table,
                            acl_checker=get_acl_checker,
                            output_fields=output_fields,
                            callback=callback,
                            **kwargs)
    for x in rows:
        x_row = x['row']
        x_name = x['name']
        x_uuid = x['uuid']
        rows_list.append(x_row)

        if object_type == "unit":
            _uuid = x['uuid']
            _unit_uuid = x['unit_uuid']
        # Count objects added.
        list_len += 1

        if object_type == "unit":
            # Set tree level based on previous unit.
            if prev_unit_uuid:
                if not _unit_uuid:
                    tree_level = 0
                elif _unit_uuid == prev_unit_uuid:
                    tree_level += 1
                elif _unit_uuid != prev_unit_unit_uuid:
                    tree_level -= 1

        # Add additional output fields.
        for attr in additional_fields:
            ldif_attribute = attr.split(":", 1)[1]
            if not ldif_viewer.get_visible([ldif_attribute], object_type,
                                        ldif_acls.get(x_uuid, [])):
                x_row.append(HIDDEN)
                continue
            try:
                attr_value = result[x_uuid][attr]
            except Exception:
                x_row.append("")
                continue
            attr_value = [str(a) for a in attr_value]
            attr_value = ListValue(attr_value)
            x_row.append(attr_value)

        if object_type == "unit":
            if tree_level > 0:
                try:
                    name_pos = x_row.index(x_name)
                except ValueError:
                    name_pos = None
                if name_pos is not None:
                    if csv:
                        x_row.pop(name_pos)
                        x_rel_path = x['rel_path']
                        x_row.insert(name_pos, x_rel_path)
                    else:
                        _name = x_row.pop(name_pos)
                        new_name = " " * tree_level
                        #new_name += "└─"
                        new_name += "└"
                        new_name += _name
                        x_row.insert(name_pos, new_name)

        # Switch row values based on output fields given.
        for x in row_switches:
            old_pos = x[0]
            new_pos = x[1]
            el = x_row.pop(old_pos)
            x_row.insert(new_pos, el)

        # Finally we have to remember the current unit to handle the tree level.
        if object_type == "unit":
            prev_unit_uuid = _uuid
            prev_unit_unit_uuid = _unit_uuid

    # Handle sort by non-index attribute.
    if manual_sort:
        sort_column = 0
        for x in table_headers:
            if x == manual_sort:
                break
            sort_column += 1
        table_sort = lambda x: str(x[sort_column])
        rows_list = sorted(rows_list, key=table_sort)
        # Handle reverse sorting.
        if reverse:
            rows_list = reversed(rows_list)

    # The rows as data: the columns and rows the table would show.
    if _caller == "API" and not as_table:
        rows_list = list(rows_list)[:max_rows]
        data = []
        for row in rows_list:
            entry = {}
            for header, value in zip(table_headers, row):
                if output_fields and header not in output_fields:
                    continue
                entry[header] = cell_value(value)
            data.append(entry)
        if object_count > max_rows:
            footer = _("Size limit exceeded. Listed {list_len} {object_type}s out of {object_count}.")
            footer = footer.format(list_len=len(data), object_type=object_type, object_count=object_count)
        else:
            footer = _("Total {list_len} {object_type}(s).")
            footer = footer.format(list_len=len(data), object_type=object_type)
        callback.send(footer)
        return data

    # Add base objects first.
    csv_list = []
    for row in rows_list:
        if csv:
            x_row = [str(x).replace("\n", ",") for x in row]
            x_row = csv_sep.join(x_row)
            csv_list.append(x_row)
        else:
            table.add_row(row)

    if csv:
        output = "\n".join(csv_list)
    else:
        # Get output string from table.
        output = table.get_string(start=0,
                            end=max_rows,
                            border=border,
                            header=header,
                            fields=output_fields)
        # Remove top/bottom borders.
        if border:
            output = "\n".join(output.split("\n")[1:-1])

        if object_count > max_rows:
            footer = _("Size limit exceeded. Listed {list_len} {object_type}s out of {object_count}.")
            footer = footer.format(list_len=list_len, object_type=object_type, object_count=object_count)
        else:
            footer = _("Total {list_len} {object_type}(s).")
            footer = footer.format(list_len=list_len, object_type=object_type)
        output = f"{output}\n\n{footer}"
    if _caller == "API":
        return callback.ok(output)
    return callback.ok(output, return_value=True)

class SessionEntry(object):
    def __init__(self, sessions, order_by):
        self.sessions = sessions
        self.order_by = order_by

    def __str__(self):
        return self.order_by

    def __repr__(self):
        # We need a string when object is used as dict key!
        return self.__str__()

    def __hash__(self):
        return hash(self.__str__())

    def __eq__(self, other):
        return self.order_by == other.order_by

    def __ne__(self, other):
        return self.order_by != other.order_by

    def __lt__(self, other):
        return self.__str__() < other.__str__()

    def __gt__(self, other):
        return self.__str__() > other.__str__()


def show_sessions(search_regex=None, sort_by="creation_time", reverse_sort=False,
    max_len=30, output_fields=None, header=True, border=True, csv=False, csv_sep=";",
    show_all=False, show_username=False, callback=default_callback, **kwargs):
    """
    Show sessions, all or selected by regex.

    Show sessions, their status etc. in a text table (PrettyTable)
    for output on a terminal.

    @oarg:sort_by:str
        Sort sessions by:
            - user
            - creation_time
            - expiration_time
            - unused_expiration_time
            - last_login
    @oarg:reverse_sort:bool Reverse sort order.
    @oarg:max_len:int Maximum sessions to add to output.

    @oarg:output_fields:list
        Output fields to show.
            Valid values are:
                - session id
                - user
                - token
                - type
                - accessgroup
                - host/client
                - host/client ip
                - last login
                - expire
                - unused exp.

    @oarg:callback:class JobCallback() class to interact with user.
    @raises:Exception If anything fails.

    @example:
        text_table = show_sessions(username="user1", sort_by="expire", max_len=50)
    """
    if output_fields is None:
        output_fields = []
    from datetime import datetime
    from otpme.lib import backend
    from otpme.lib.classes.session import calc_expire_time
    from otpme.lib.classes.session import get_child_sessions
    from otpme.lib.classes.session import calc_unused_expire_time
    fields = []
    border = True

    try:
        if output_fields:
            output_fields = output_fields.split(",")
    except Exception:
        return callback.error("Wrong format of output fields.")

    # Default sorting should be "newest on top" but sorted(reverse=True) is the
    # other way around. So we have to invert it.
    reverse_sort_fix_fields = [
            "creation_time",
            "expiration_time",
            "unused_expiration_time",
            "last_login",
            ]
    if sort_by in reverse_sort_fix_fields:
        if reverse_sort:
            reverse_sort = False
        else:
            reverse_sort = True

    # Tree level must be negative for reverse sorting.
    if reverse_sort:
        tree_level_multiplier = -1
    else:
        tree_level_multiplier = 1


    write_acls = [
                "delete:session",
                ]

    read_acls = [
                "view:session",
            ]

    # Combine all ACLs to be checked.
    verify_acls = write_acls + read_acls

    if show_all:
        if show_username is None:
            show_username = True
        if search_regex is None:
            search_regex = "*"

    if search_regex is not None:
        if show_username is None:
            show_username = True

    # Admin user does not need ACL check.
    if config.auth_token:
        if config.auth_token.is_admin():
            verify_acls = None
            if search_regex is None:
                search_regex = config.auth_user.name
        else:
            # Non-admin users must always do a users search to get ACLs checked.
            if search_regex is None:
                search_regex = config.auth_user.name

    # In API mode without fake auth token we cannot verify ACLs.
    if config.use_api and not config.auth_token:
        verify_acls = None

    # Get users based on ACLs.
    if verify_acls or search_regex:
        user_list = backend.search(realm=config.realm,
                                object_type="user",
                                attribute="name",
                                value=search_regex,
                                return_type="uuid",
                                order_by="name",
                                verify_acls=verify_acls)
        user_list = list(set(user_list))

    # Get all sessions.
    search_attrs = {}
    if search_regex and user_list:
        search_attrs['user_uuid'] = {'values':user_list}
    else:
        search_attrs['uuid'] = {'value':"*"}
        if config.auth_token:
            search_attrs['user_uuid'] = {'value':config.auth_token.owner_uuid}
    return_attributes = [
                        'name',
                        'session_id',
                        'session_type',
                        'user_uuid',
                        'token_uuid',
                        'accessgroup',
                        'client',
                        'client_ip',
                        'creation_time',
                        'timeout',
                        'temp_pass',
                        'unused_timeout',
                        'last_used',
                        ]
    session_list = backend.search(object_type="session",
                                sort_by="user_uuid",
                                attributes=search_attrs,
                                return_type="uuid",
                                return_attributes=return_attributes)
    # Check if we got sessions for more than one user.
    user_uuids = []
    for x in session_list:
        try:
            user_uuid = session_list[x]['user_uuid']
        except KeyError:
            continue
        if user_uuid in user_uuids:
            continue
        user_uuids.append(user_uuid)
        if len(user_uuids) > 1:
            if show_username is None:
                show_username = True
            break

    if show_username:
        table_headers = [
                        "session id",
                        "user",
                        "token",
                        "type",
                        "temp_pass",
                        "accessgroup",
                        "host/client",
                        "host/client ip",
                        "last login",
                        "expire",
                        "unused exp.",
                        ]
    else:
        table_headers = [
                        "session id",
                        "token",
                        "type",
                        "temp_pass",
                        "accessgroup",
                        "host/client",
                        "host/client ip",
                        "last login",
                        "expire",
                        "unused exp.",
                        ]

    for f in output_fields:
        if f in table_headers:
            fields.append(f)
        else:
            msg = _("Unknown field: {field}")
            msg = msg.format(field=f)
            return callback.error(msg)

    # Define output table using prettytable.
    table = PrettyTable(table_headers,
                        header_style="title",
                        vrules=NONE,
                        hrules=FRAME)
    table.align = "l"
    #table.align["column1"] = "r"
    #table.align["column2"] = "c"
    table.padding_width = 0
    table.right_padding_width = 1

    # Handle CSV output.
    if csv:
        csv_list = []

    # List that will hold all parent sessions.
    parent_session_list = []
    # Will hold all child sessions.
    child_sessions = {}
    child_session_list = []
    # Walk through sessions to create a list with all child sessions.
    for session_uuid in session_list:
        x_childs = get_child_sessions(session_uuid)
        child_sessions[session_uuid] = x_childs
        child_session_list += x_childs.keys()

    # Create list with parent sessions.
    for session_uuid in session_list:
        if session_uuid in parent_session_list:
            continue
        if session_uuid in child_session_list:
            continue
        parent_session_list.append(session_uuid)

    # Make sure we do not process more sessions than max_len.
    if len(parent_session_list) >= max_len:
        parent_session_list = parent_session_list[:max_len]

    # Dictionary to hold all session instances grouped by parent session.
    session_count = 0
    session_entries = []
    session_add_count = 0
    all_session_count = len(session_list)

    for parent_session in parent_session_list:
        # List that will hold all session instances in the correct order.
        slist = [ parent_session ]
        # Dictionary used to sort child sessions.
        cdict = {}
        try:
            child_list = child_sessions[parent_session]
        except KeyError:
            child_list = {}
        # Walk trough all child sessions.
        for child_uuid in child_list:
            if child_uuid not in session_list:
                continue
            # Set tree level for normal or reverse order.
            tree_level = int(child_list[child_uuid]) \
                        * tree_level_multiplier
            # Set sort key based sort_by.
            if sort_by == "user":
                try:
                    user_uuid = session_list[child_uuid]['user_uuid'][0]
                except KeyError:
                    continue
                result = backend.search(object_type="user",
                                        attribute="uuid",
                                        value=user_uuid,
                                        return_type="name")
                if result:
                    user_name = result[0]
                else:
                    user_name = "N/A"
                sort_key = str(user_name)
            elif sort_by == "creation_time":
                try:
                    creation_time = session_list[child_uuid]['creation_time'][0]
                except KeyError:
                    continue
                sort_key = str(creation_time)
            elif sort_by == "expiration_time":
                try:
                    timeout = session_list[child_uuid]['timeout'][0]
                    creation_time = session_list[child_uuid]['creation_time'][0]
                except KeyError:
                    continue
                session_expire = calc_expire_time(creation_time, timeout)
                sort_key = str(session_expire)
            elif sort_by == "unused_expiration_time":
                try:
                    last_used = session_list[child_uuid]['last_used']
                except KeyError:
                    continue
                unused_session_expire = 0
                if last_used:
                    try:
                        timeout = session_list[child_uuid]['timeout'][0]
                        creation_time = session_list[child_uuid]['creation_time'][0]
                        unused_timeout = session_list[child_uuid]['unused_timeout'][0]
                    except KeyError:
                        continue
                    expire_time = calc_expire_time(creation_time, timeout)
                    unused_session_expire = calc_unused_expire_time(expire_time,
                                                                    last_used,
                                                                    unused_timeout)
                sort_key = str(unused_session_expire)
            elif sort_by == "last_login":
                try:
                    last_used = session_list[child_uuid]['last_used']
                except KeyError:
                    continue
                if last_used is None:
                    last_used = 0
                sort_key = str(last_used)
            else:
                try:
                    last_used = session_list[child_uuid]['last_used']
                except KeyError:
                    continue
                unused_session_expire = 0
                if last_used:
                    try:
                        timeout = session_list[child_uuid]['timeout'][0]
                        creation_time = session_list[child_uuid]['creation_time'][0]
                        unused_timeout = session_list[child_uuid]['unused_timeout'][0]
                    except KeyError:
                        continue
                    expire_time = calc_expire_time(creation_time, timeout)
                    unused_session_expire = calc_unused_expire_time(expire_time,
                                                                    last_used,
                                                                    unused_timeout)
                sort_key = str(unused_session_expire)

            try:
                child_session_name = session_list[child_uuid]['name'][0]
            except KeyError:
                continue
            cdict_key = f"{tree_level} {sort_key} {child_session_name}"
            cdict[cdict_key] = child_uuid

        # Put child sessions sorted into slist.
        for dict_key in sorted(cdict, reverse=reverse_sort):
            child_session = cdict[dict_key]
            slist.append(child_session)

        if sort_by == "user":
            try:
                user_uuid = session_list[parent_session]['user_uuid'][0]
            except KeyError:
                continue
            result = backend.search(object_type="user",
                                    attribute="uuid",
                                    value=user_uuid,
                                    return_type="name")
            if result:
                user_name = result[0]
            else:
                user_name = "N/A"
            sort_key = str(user_name)
        elif sort_by == "creation_time":
            try:
                parent_session_creation_time = session_list[parent_session]['creation_time'][0]
            except KeyError:
                continue
            sort_key = str(parent_session_creation_time)
        elif sort_by == "expiration_time":
            try:
                timeout = session_list[parent_session]['timeout'][0]
                creation_time = session_list[parent_session]['creation_time'][0]
            except KeyError:
                continue
            session_expire = calc_expire_time(creation_time, timeout)
            sort_key = str(session_expire)
        elif sort_by == "unused_expiration_time":
            try:
                last_used = session_list[parent_session]['last_used']
            except KeyError:
                continue
            unused_session_expire = 0
            if last_used:
                try:
                    timeout = session_list[parent_session]['timeout'][0]
                    creation_time = session_list[parent_session]['creation_time'][0]
                    unused_timeout = session_list[parent_session]['unused_timeout'][0]
                except KeyError:
                    continue
                expire_time = calc_expire_time(creation_time, timeout)
                unused_session_expire = calc_unused_expire_time(expire_time,
                                                                last_used,
                                                                unused_timeout)
            sort_key = str(unused_session_expire)
        elif sort_by == "last_login":
            try:
                last_used = session_list[parent_session]['last_used']
            except KeyError:
                continue
            sort_key = str(last_used)
        else:
            try:
                timeout = session_list[parent_session]['timeout'][0]
                creation_time = session_list[parent_session]['creation_time'][0]
            except KeyError:
                continue
            session_expire = calc_expire_time(creation_time, timeout)
            sort_key = str(session_expire)

        # Make sure we do not process more sessions than max_len.
        session_count += len(slist)
        if session_count <= max_len:
            # Append session entry to session list..
            session_entry = SessionEntry(slist, sort_key)
            session_entries.append(session_entry)
            session_add_count = session_count

    if all_session_count > max_len:
        footer = _("Size limit exceeded. Listed {session_add_count} sessions out of {all_session_count}.")
        footer = footer.format(session_add_count=session_add_count, all_session_count=all_session_count)
    else:
        footer = _("Total {session_add_count} sessions.")
        footer = footer.format(session_add_count=session_add_count)

    # Walk through sorted list of sessions grouped by parent/child relation.
    for session_entry in sorted(session_entries, reverse=reverse_sort):
        # Get list of child sessions for this sessions.
        sessions = session_entry.sessions
        # Helper variable to check if current session is the parent session.
        count = 0
        # Walk through list of child sessions.
        for session_uuid in sessions:
            x_row = []
            try:
                last_used = session_list[session_uuid]['last_used']
                last_login = datetime.fromtimestamp(float(last_used))
            except Exception:
                pass
            # Get expire time.
            try:
                timeout = session_list[session_uuid]['timeout'][0]
            except KeyError:
                timeout = None
            try:
                creation_time = session_list[session_uuid]['creation_time'][0]
            except KeyError:
                creation_time = None
            session_expire = None
            if creation_time and timeout:
                session_expire = calc_expire_time(creation_time, timeout)
            expire = None
            if session_expire:
                expire = datetime.fromtimestamp(session_expire)
            # Get unsued expire time.
            try:
                last_used = session_list[session_uuid]['last_used']
            except KeyError:
                last_used = None
            unused_session_expire = 0
            if last_used:
                try:
                    unused_timeout = session_list[session_uuid]['unused_timeout'][0]
                except KeyError:
                    unused_timeout = None
                if unused_timeout:
                    expire_time = calc_expire_time(creation_time, timeout)
                    unused_session_expire = calc_unused_expire_time(expire_time,
                                                                    last_used,
                                                                    unused_timeout)
            unused_expire = None
            if unused_session_expire:
                unused_expire = datetime.fromtimestamp(unused_session_expire)

            # Add tailing "*" for parent session IDs
            try:
                session_id = session_list[session_uuid]['session_id'][0]
            except KeyError:
                continue
            if count == 0:
                x_row.append(f"{session_id}*")
            else:
                x_row.append(session_id)

            if show_username:
                try:
                    user_uuid = session_list[session_uuid]['user_uuid'][0]
                except KeyError:
                    user_uuid = None
                user_name = "N/A"
                if user_uuid:
                    result = backend.search(object_type="user",
                                            attribute="uuid",
                                            value=user_uuid,
                                            return_type="name")
                    if result:
                        user_name = result[0]
                x_row.append(user_name)

            try:
                token_uuid = session_list[session_uuid]['token_uuid'][0]
            except KeyError:
                token_uuid = None
            token_path = "N/A"
            if token_uuid:
                result = backend.search(object_type="token",
                                        attribute="uuid",
                                        value=token_uuid,
                                        return_type="rel_path")
                if result:
                    token_path = result[0]
            x_row.append(token_path)

            try:
                session_type = session_list[session_uuid]['session_type'][0]
            except KeyError:
                session_type = "N/A"
            x_row.append(session_type)

            try:
                temp_pass = session_list[session_uuid]['temp_pass'][0]
            except KeyError:
                temp_pass = False
            x_row.append(temp_pass)

            # Indent child sessions.
            try:
                session_ag_uuid = session_list[session_uuid]['accessgroup'][0]
            except KeyError:
                session_ag_uuid = None
            session_ag_name = "N/A"
            if session_ag_uuid:
                result = backend.search(object_type="accessgroup",
                                        attribute="uuid",
                                        value=session_ag_uuid,
                                        return_type="name")
                if result:
                    session_ag_name = result[0]
            if count > 0:
                access_group_string = f" {session_ag_name}"
            else:
                access_group_string = str(session_ag_name)
            x_row.append(access_group_string)

            try:
                session_client_uuid = session_list[session_uuid]['client'][0]
            except KeyError:
                session_client_uuid = None
            session_client_name = "N/A"
            if session_client_uuid:
                result = backend.search(attribute="uuid",
                                        value=session_client_uuid,
                                        return_type="name")
                if result:
                    session_client_name = result[0]
            x_row.append(session_client_name)

            try:
                session_client_ip = session_list[session_uuid]['client_ip'][0]
            except KeyError:
                session_client_ip = "N/A"
            x_row.append(session_client_ip)

            try:
                last_used = session_list[session_uuid]['last_used']
            except KeyError:
                last_used = None
            if last_used:
                last_login_string = last_login.strftime('%H:%M:%S %d.%m.')
            else:
                last_login_string = " " * 15

            x_row.append(last_login_string)

            if expire:
                expire_string = expire.strftime('%H:%M:%S %d.%m.')
            else:
                expire_string = ""
            x_row.append(expire_string)

            if unused_expire:
                unused_expire_string = unused_expire.strftime('%H:%M:%S %d.%m.')
            else:
                unused_expire_string = ""
            x_row.append(unused_expire_string)

            count += 1

            # Add row to table.
            if csv:
                x_row = [str(x).replace("\n", ",") for x in x_row]
                x_row = csv_sep.join(x_row)
                csv_list.append(x_row)
            else:
                table.add_row(x_row)

    # Handle CSV output.
    if csv:
        output = "\n".join(csv_list)
    else:
        # Get output string from table.
        output = table.get_string(header=header, border=border, fields=fields)
        # Remove top border.
        if border:
            output = "\n".join(output.split("\n")[1:-1])
        output = f"{output}\n\n{footer}"
    return callback.ok(output, return_value=True)

@object_list_cache.cache_function()
def list_objects(object_type, show_all=False, reverse=False,
    show_templates=False, search_regex=None, attribute=None,
    _caller="CLIENT", **kwargs):
    """ Handle object 'list' command. A line each, a list for "API". """
    from otpme.lib import backend
    write_acls = [
                "edit",
                "edit:description",
                "assign:policy",
                "remove:policy",
                "enable:object",
                "disable:object",
                "enable:acl_inheritance",
                "disable:acl_inheritance",
                ]

    read_acls = [
                "view_public",
                "view:status",
                "view:policies",
                "view:acl_inheritance",
                "view:description",
            ]

    # Add object related ACLs to check for.
    write_acls += object_register[object_type]['write_acls']
    read_acls += object_register[object_type]['read_acls']

    if show_all:
        show_only_editable_objects = False
    else:
        show_only_editable_objects = True

    # Combine all ACLs to be checked.
    verify_acls = write_acls + read_acls

    # If we will show only objects the user has edit permissions on
    # we do not have to query for any "view-only" ACLs. This way the
    # query is faster.
    if show_only_editable_objects:
        verify_acls = write_acls

    # Admin user does not need ACL check.
    if config.auth_token:
        if config.auth_token.is_admin():
            verify_acls = None

    # In API mode without fake auth token we cannot verify ACLs.
    if config.use_api and not config.auth_token:
        verify_acls = None

    # A path that ends with a slash asks for the objects of that unit.
    unit_filter = get_unit_filter(search_regex)
    if unit_filter is not False:
        # The path itself is answered by the unit, so what is left to
        # match is every name below it.
        search_regex = "*"

    if search_regex is None:
        search_regex = "*"

    if str(search_regex).startswith("/"):
        sort_by = "path"
        return_type = "path"
        search_attribute="path"
    elif "/" in str(search_regex):
        sort_by = "rel_path"
        return_type = "rel_path"
        search_attribute="rel_path"
    else:
        if object_type in config.name_uniq_objects:
            sort_by = "name"
            return_type = "name"
            search_attribute="name"
        else:
            sort_by = "rel_path"
            return_type = "rel_path"
            search_attribute="rel_path"
        if attribute:
            # What is listed stays what it is without --attribute. It
            # used to be the relative path for every type, and a realm
            # or a site has none, so those listed "None".
            search_attribute = attribute
            sort_by = attribute

    if object_type == "token":
        search_attribute="rel_path"

    # Do not show template objects by default.
    search_attributes = {
                        search_attribute    : {'value':search_regex},
                        'template'          : {'value':show_templates},
                        }
    if unit_filter:
        search_attributes['unit'] = {'value':unit_filter}
    # Get objects based on search regex and ACLs assiged.
    try:
        object_list = backend.search(realm=config.realm,
                                site=config.site,
                                attributes=search_attributes,
                                object_type=object_type,
                                order_by=sort_by,
                                reverse_order=reverse,
                                return_type=return_type,
                                verify_acls=verify_acls)
    except Exception as e:
        # Not returned: it would be the list for whoever asked.
        msg = _("Failed to list {object_type}: {e}")
        msg = msg.format(object_type=object_type, e=e)
        raise OTPmeException(msg) from e

    object_list = sorted(set([str(x) for x in object_list]))
    if _caller == "API":
        return object_list
    response = "\n".join(object_list)

    return response

def list_sessions(search_regex=None, show_all=False, **kwargs):
    """ Handle 'session list' command. """
    from otpme.lib import backend
    write_acls = [
                "edit:session",
                ]

    read_acls = [
                "view:session",
            ]

    if show_all:
        show_only_editable_objects = False
    else:
        show_only_editable_objects = True

    # Combine all ACLs to be checked.
    verify_acls = write_acls + read_acls

    # If we will show only objects the user has edit permissions on
    # we do not have to query for any "view-only" ACLs. This way the
    # query is faster.
    if show_only_editable_objects:
        verify_acls = write_acls

    # Admin user does not need ACL check.
    if config.auth_token:
        if config.auth_token.is_admin():
            verify_acls = None

    # In API mode without fake auth token we cannot verify ACLs.
    if config.use_api and not config.auth_token:
        verify_acls = None

    if search_regex is None:
        search_regex = "*"

    # Get users based on ACLs.
    user_list = backend.search(realm=config.realm,
                            site=config.site,
                            object_type="user",
                            attribute="name",
                            value=search_regex,
                            return_type="uuid",
                            order_by="name",
                            verify_acls=verify_acls)

    user_list = list(set(user_list))

    # Get all sessions.
    session_ids = []
    if user_list:
        search_attrs = {}
        search_attrs['user_uuid'] = {'values':user_list}
        return_attributes = ['session_id', 'user_uuid']
        session_list = backend.search(object_type="session",
                                    sort_by="user_uuid",
                                    attributes=search_attrs,
                                    return_type="uuid",
                                    return_attributes=return_attributes)
        # Check for each session if user is allowed to view/list it.
        for session_uuid in session_list:
            user_uuid = session_list[session_uuid]['user_uuid'][0]
            session_id = session_list[session_uuid]['session_id'][0]
            u = backend.get_object(object_type="user",
                                    realm=config.realm,
                                    uuid=user_uuid)
            if not u.verify_acl("view:session"):
                if not u.verify_acl("delete:session"):
                    continue
            session_ids.append(session_id)
    response = "\n".join(session_ids)
    return response

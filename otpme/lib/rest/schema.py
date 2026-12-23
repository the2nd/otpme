# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" Which commands the REST API has and what each of them takes.

A command is there when the help dict of its type names it in
'_rest_commands': one list per type (and per sub type), to be read at
one glance, and nothing is open that is not named there. Its fields
come from the same syntax the command line is parsed with
('cmd', see cli.get_opts()), so a command takes the same over REST as
on the command line, under the name the command line gives it: the
option "-r :replace=True:" is the field "replace", "--valid :valid:"
the field "valid", the parameter <"group"> the field "group". The
object is the field "object".
"""
import os

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import stuff
from otpme.lib import config
from otpme.lib.rest import API_PREFIX

from otpme.lib.exceptions import *

# Options that only the command line client reads: it fills in what
# they say (e.g. a password from stdin) before it sends the command.
CLIENT_ONLY_PREFIXES = ("stdin_",)
# Set by restd for every command, never by the request. gen_qrcode:
# the QR code of a new token is made for a terminal, escape codes that
# are of no use in JSON.
RESERVED_FIELDS = ("force", "object", "gen_qrcode")
# The form of the table of show (--raw, --csv, --csv-sep): show gives
# its rows as data over REST.
TABLE_ONLY_FIELDS = ("header", "csv", "csv_sep")
# The key of the list of REST commands in a help dict.
REST_COMMANDS_KEY = "_rest_commands"
# The key of the list of REST commands that answer with data too: a
# list of strings in "data", from the method called with _caller="API".
REST_DATA_KEY = "_rest_data"

class RestBadRequest(OTPmeException):
    """ The request does not fit the command. """
    pass

def _strip(value, start, end):
    """ value without start and end, None if it has not both. """
    if len(value) < len(start) + len(end):
        return None
    if not value.startswith(start) or not value.endswith(end):
        return None
    if end:
        return value[len(start):-len(end)]
    return value[len(start):]

def _value_kind(value):
    """ The kind and name of an option value or a parameter.

    Returns (kind, name, is_file), kind one of list, dict, string, any.
    """
    is_file = False
    x = _strip(value, "file:", "")
    if x is not None:
        value = x
        is_file = True
    for start, end, kind in (("[", "]", "list"),
                            ("{", "}", "dict"),
                            ('"', '"', "string")):
        x = _strip(value, start, end)
        if x is not None:
            return kind, x, is_file
    if is_file:
        return "string", value, is_file
    return "any", value, is_file

def _add_field(fields, name, field):
    """ Add a field. Two options of one name (--enable and --disable)
    make one field with both values; two of one kind are two names
    for the same (--host-key-len and --node-key-len). """
    if name in fields:
        old = fields[name]
        if old['kind'] == "flag" and field['kind'] == "flag":
            for x in field['values']:
                if x not in old['values']:
                    old['values'].append(x)
            return
        if old['kind'] == field['kind'] and old['multi'] == field['multi']:
            old['required'] = old['required'] and field['required']
            return
        msg = _("Field given twice: {name}")
        msg = msg.format(name=name)
        raise OTPmeException(msg)
    fields[name] = field

def parse_syntax(command_syntax):
    """ The fields of a command, out of its syntax.

    Returns a dict:

        object      "required", "optional" or None
        fields      name -> {'kind', 'required', 'multi', 'values'}

    kind is flag (an option without value: only the values in
    'values'), list, dict, string or any (whatever string_to_type()
    makes of a text, like on the command line).
    """
    result = {
            'object'    : None,
            'fields'    : {},
            }
    fields = result['fields']
    if not command_syntax:
        return result
    parts = command_syntax.split(" ")
    while parts:
        part = parts.pop(0)
        if not part:
            continue
        # Options.
        if part.startswith("-"):
            if not parts:
                msg = _("Option without value in syntax: {option}")
                msg = msg.format(option=part)
                raise OTPmeException(msg)
            value = parts.pop(0)
            required = False
            x = _strip(value, "::", "::")
            if x is not None:
                required = True
                value = x
            else:
                x = _strip(value, ":", ":")
                if x is None:
                    msg = _("Invalid option value in syntax: {option} {value}")
                    msg = msg.format(option=part, value=value)
                    raise OTPmeException(msg)
                value = x
            multi = False
            x = _strip(value, "+", "+")
            if x is not None:
                multi = True
                value = x
            if "=" in value:
                name, fixed = value.split("=", 1)
                field = {
                        'kind'      : "flag",
                        'required'  : False,
                        'multi'     : False,
                        'values'    : [stuff.string_to_type(fixed)],
                        }
            else:
                kind, name, _is_file = _value_kind(value)
                field = {
                        'kind'      : kind,
                        'required'  : required,
                        'multi'     : multi,
                        'values'    : None,
                        }
            _add_field(fields, name, field)
            continue

        # key=value parameters (e.g. <attribute>=[value]).
        if "=" in part:
            key, val = part.split("=", 1)
            for x, is_key in ((key, True), (val, False)):
                required = True
                name = _strip(x, "<", ">")
                if name is None:
                    name = _strip(x, "[", "]")
                    required = False
                if name is None:
                    msg = _("Invalid parameter in syntax: {para}")
                    msg = msg.format(para=part)
                    raise OTPmeException(msg)
                kind = "string" if is_key else "any"
                _add_field(fields, name, {'kind'      : kind,
                                        'required'  : required,
                                        'multi'     : False,
                                        'values'    : None})
            continue

        # Parameters and the object.
        required = True
        value = _strip(part, "<", ">")
        if value is None:
            value = _strip(part, "[", "]")
            required = False
        if value is None:
            msg = _("Invalid parameter in syntax: {para}")
            msg = msg.format(para=part)
            raise OTPmeException(msg)
        if value in ("|object|", "|objects|"):
            result['object'] = "required" if required else "optional"
            continue
        kind, name, _is_file = _value_kind(value)
        _add_field(fields, name, {'kind'      : kind,
                                'required'  : required,
                                'multi'     : False,
                                'values'    : None})

    # What only the command line client reads and what we set ourselves.
    for name in list(fields):
        if name.startswith(CLIENT_ONLY_PREFIXES) or name in RESERVED_FIELDS:
            fields.pop(name)
        elif name in TABLE_ONLY_FIELDS:
            fields.pop(name)
    return result

def _bad(msg, **kwargs):
    raise RestBadRequest(msg.format(**kwargs))

def _convert(name, field, value):
    """ The value a field gives the command, from what the JSON says. """
    kind = field['kind']
    if field['multi']:
        if not isinstance(value, list):
            _bad(_("Field needs a list: {name}"), name=name)
        single = dict(field, multi=False)
        return [_convert(name, single, x) for x in value]
    if kind == "flag":
        # An option like -r :replace=True: is a bool. false is the
        # same as leaving it out.
        if all(isinstance(x, bool) for x in field['values']):
            if not isinstance(value, bool):
                _bad(_("Field needs true or false: {name}"), name=name)
            return value
        if isinstance(value, bool) or value not in field['values']:
            _bad(_("Invalid value for field: {name}"), name=name)
        return value
    if kind == "list":
        if not isinstance(value, list) \
        or not all(isinstance(x, str) for x in value):
            _bad(_("Field needs a list of strings: {name}"), name=name)
        return value
    if kind == "dict":
        if not isinstance(value, dict):
            _bad(_("Field needs an object: {name}"), name=name)
        return value
    if kind == "string":
        if not isinstance(value, str):
            _bad(_("Field needs a string: {name}"), name=name)
        return value
    # Like on the command line: a text becomes what string_to_type()
    # makes of it, a number or a bool stays what it is.
    if isinstance(value, str):
        return stuff.string_to_type(value)
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    _bad(_("Invalid value for field: {name}"), name=name)

def build_command_args(syntax, body, extra_fields=None):
    """ The command args a request gives, checked against the syntax.

    syntax is what parse_syntax() returns, body the JSON object of the
    request. extra_fields are fields the request may have on top of the
    syntax (the sub type of an object to add), taken as they are.

    Returns (object_identifier, command_args). Raises RestBadRequest.
    """
    if extra_fields is None:
        extra_fields = ()
    if not isinstance(body, dict):
        _bad(_("The request needs a JSON object."))
    fields = syntax['fields']
    object_identifier = body.get('object')
    if object_identifier is not None and not isinstance(object_identifier, str):
        _bad(_("Field needs a string: {name}"), name="object")
    if syntax['object'] is None and object_identifier is not None:
        _bad(_("Unknown field: {name}"), name="object")
    if syntax['object'] == "required" and not object_identifier:
        _bad(_("Missing field: {name}"), name="object")

    command_args = {}
    for name, value in body.items():
        if name == "object":
            continue
        if name in extra_fields:
            if not isinstance(value, str):
                _bad(_("Field needs a string: {name}"), name=name)
            command_args[name] = value
            continue
        if name not in fields:
            _bad(_("Unknown field: {name}"), name=name)
        field = fields[name]
        value = _convert(name, field, value)
        # A bool option that was not set: as if it was not there.
        if field['kind'] == "flag" and value not in field['values']:
            continue
        command_args[name] = value
    for name, field in fields.items():
        if field['required'] and name not in command_args:
            _bad(_("Missing field: {name}"), name=name)
    return object_identifier, command_args

def check_ovals(entry, command_args):
    """ The values the help entry allows (ovals). The command line
    checks them in check_rapi_opts(), but not for _caller="API", and a
    data command runs with it: return_type="instance" would give
    objects. """
    ovals = entry.get('ovals') or {}
    for name, values in ovals.items():
        if name not in command_args:
            continue
        value = command_args[name]
        if isinstance(value, list):
            given = value
        else:
            given = [value]
        for x in given:
            if x in values:
                continue
            _bad(_("Invalid argument value: {x_attr}: {x_val}"),
                x_attr=name, x_val=x)

def get_help_map():
    """ The help dicts of all commands, loaded on first use. """
    from otpme.lib import help as _help
    if not _help.command_map:
        from otpme.lib.help.register import register_help
        register_help()
    return _help.command_map

def get_help_entry(command, sub_type, subcommand, help_map=None):
    """ The help entry the command line takes for a command.

    The one of the type if it has a syntax, else the one of the sub
    type (see CommandHandler.get_command_syntax()).

    Returns (mod_name, entry), (None, None) if there is none. mod_name
    is "main" for the type, else the sub type.
    """
    if help_map is None:
        help_map = get_help_map()
    try:
        cmd_map = help_map[command]
    except KeyError:
        return None, None
    mod_names = ["main"]
    if sub_type:
        mod_names.append(sub_type)
    for mod_name in mod_names:
        try:
            entry = cmd_map[mod_name][subcommand]
        except (KeyError, TypeError):
            continue
        if not isinstance(entry, dict):
            continue
        if 'cmd' not in entry:
            continue
        return mod_name, entry
    return None, None

def is_rest_command(command, mod_name, subcommand, help_map=None):
    """ If the help dict of a type (mod_name) opens a command for REST. """
    if help_map is None:
        help_map = get_help_map()
    if subcommand.startswith("_"):
        return False
    try:
        rest_commands = help_map[command][mod_name][REST_COMMANDS_KEY]
    except (KeyError, TypeError):
        return False
    return subcommand in rest_commands

def is_rest_data(command, mod_name, subcommand, help_map=None):
    """ If a REST command answers with data too (REST_DATA_KEY). """
    if help_map is None:
        help_map = get_help_map()
    if not is_rest_command(command, mod_name, subcommand,
                        help_map=help_map):
        return False
    try:
        rest_data = help_map[command][mod_name][REST_DATA_KEY]
    except (KeyError, TypeError):
        return False
    return subcommand in rest_data

def get_rest_commands(help_map=None):
    """ All commands open for REST.

    Returns {(command, subcommand): {mod_name: entry}}: mod_name is
    "main" for the type, else the sub type the entry is for.
    """
    if help_map is None:
        help_map = get_help_map()
    rest_commands = {}
    for command in sorted(help_map):
        for mod_name in sorted(help_map[command]):
            mod_map = help_map[command][mod_name]
            if not isinstance(mod_map, dict):
                continue
            for subcommand in sorted(mod_map.get(REST_COMMANDS_KEY, [])):
                if not is_rest_command(command, mod_name, subcommand,
                                    help_map=help_map):
                    continue
                entry = mod_map.get(subcommand)
                if not isinstance(entry, dict) or 'cmd' not in entry:
                    continue
                key = (command, subcommand)
                if key not in rest_commands:
                    rest_commands[key] = {}
                rest_commands[key][mod_name] = entry
    return rest_commands

def _field_schema(field):
    """ The JSON schema of a field. """
    kind = field['kind']
    if kind == "flag":
        values = field['values']
        if all(isinstance(x, bool) for x in values):
            schema = {'type': "boolean"}
        else:
            schema = {'enum': list(values)}
    elif kind == "list":
        schema = {'type': "array", 'items': {'type': "string"}}
    elif kind == "dict":
        schema = {'type': "object"}
    elif kind == "string":
        schema = {'type': "string"}
    else:
        schema = {'type': ["string", "integer", "number", "boolean"]}
    if field['multi']:
        schema = {'type': "array", 'items': schema}
    return schema

def request_schema(entry, sub_type=None, sub_type_attribute=None):
    """ The JSON schema of a request for a help entry. """
    syntax = parse_syntax(entry['cmd'])
    properties = {}
    required = []
    if syntax['object']:
        properties['object'] = {'type': "string"}
        if syntax['object'] == "required":
            required.append("object")
    if sub_type and sub_type_attribute:
        properties[sub_type_attribute] = {'const': sub_type}
    ovals = entry.get('ovals') or {}
    for name in sorted(syntax['fields']):
        field = syntax['fields'][name]
        properties[name] = _field_schema(field)
        if name in ovals and field['kind'] == "string" \
        and not field['multi']:
            properties[name] = {'enum': list(ovals[name])}
        if field['required']:
            required.append(name)
    schema = {
            'type'                  : "object",
            'properties'            : properties,
            'additionalProperties'  : False,
            }
    if required:
        schema['required'] = required
    return schema

RESPONSE_SCHEMA = {
        'type'          : "object",
        'properties'    : {
                'status'    : {'type': "boolean"},
                'output'    : {'type': "string"},
                'error'     : {'type': "string"},
                },
        }

# The answer of a command that gives data: the same, and "data".
RESPONSE_DATA_SCHEMA = {
        'type'          : "object",
        'properties'    : dict(RESPONSE_SCHEMA['properties'],
                            data={'type': "array",
                                'items': {'type': "string"}}),
        }
# show: a row an object, the column headers its keys. A cell is a
# string, a list of strings, or null if the token may not see it.
RESPONSE_ROWS_SCHEMA = {
        'type'          : "object",
        'properties'    : dict(RESPONSE_SCHEMA['properties'],
                            data={'type': "array",
                                'items': {
                                    'type'                  : "object",
                                    'additionalProperties'  : {
                                        'type'  : ["string", "array", "null"],
                                        'items' : {'type': "string"},
                                        },
                                    }}),
        }

def build_openapi(help_map=None, sub_types=None):
    """ The OpenAPI document of all REST commands. """
    if sub_types is None:
        from otpme.lib.protocols.server.mgmt1 import sub_types
    rest_commands = get_rest_commands(help_map=help_map)
    paths = {}
    for (command, subcommand), entries in sorted(rest_commands.items()):
        sub_type_attribute = sub_types.get(command)
        variants = []
        for mod_name, entry in sorted(entries.items()):
            sub_type = None
            if mod_name != "main":
                sub_type = mod_name
            schema = request_schema(entry, sub_type=sub_type,
                            sub_type_attribute=sub_type_attribute)
            variants.append(schema)
        if len(variants) == 1:
            body_schema = variants[0]
        else:
            body_schema = {'oneOf': variants}
        summary = ""
        for entry in entries.values():
            try:
                summary = entry['_help']['cmd']
            except (KeyError, TypeError):
                continue
            break
        gives_data = False
        for mod_name in entries:
            if is_rest_data(command, mod_name, subcommand,
                            help_map=help_map):
                gives_data = True
        responses = {}
        for code, text in (("200", "The command worked."),
                        ("400", "The request does not fit the command."),
                        ("401", "No valid JWT."),
                        ("404", "No such command or object."),
                        ("409", "The command wanted to ask something."),
                        ("422", "The command failed."),
                        ("503", "Not the master node, or the cluster is not ready.")):
            response_schema = RESPONSE_SCHEMA
            if gives_data and code == "200":
                response_schema = RESPONSE_DATA_SCHEMA
                if subcommand == "show":
                    response_schema = RESPONSE_ROWS_SCHEMA
            responses[code] = {
                    'description'   : text,
                    'content'       : {'application/json': {'schema': response_schema}},
                    }
        path = f"{API_PREFIX}/{command}/{subcommand}"
        paths[path] = {
                'post'  : {
                    'summary'       : summary,
                    'operationId'   : f"{command}_{subcommand}",
                    'tags'          : [command],
                    'requestBody'   : {
                            'required'  : True,
                            'content'   : {'application/json': {'schema': body_schema}},
                            },
                    'responses'     : responses,
                    },
                }
    # The auth requests of users, not a command of mgmtd.
    from otpme.lib.rest import userauth
    paths.update(userauth.build_openapi_paths(RESPONSE_SCHEMA))
    document = {
            'openapi'   : "3.1.0",
            'info'      : {
                    'title'     : "OTPme REST API",
                    'version'   : config.my_version,
                    },
            'paths'     : paths,
            'components': {
                    'securitySchemes'   : {
                            'jwt'   : {
                                    'type'          : "http",
                                    'scheme'        : "bearer",
                                    'bearerFormat'  : "JWT",
                                    },
                            },
                    },
            'security'  : [{'jwt': []}],
            }
    return document

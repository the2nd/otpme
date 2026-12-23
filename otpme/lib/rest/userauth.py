# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" Auth requests of users over REST: auth/verify, auth/verify_mschap
and auth/logout.

A normal auth request, as RADIUS or "otpme-auth verify" send it: an
application that may use the REST API (its JWT, see auth.py) asks if a
user's password or OTP is right for a client. restd hands it on to the
authd of this node over its socket, as the RADIUS module does, so it is
the same request: the client gives the access group, with its policies,
fail counts, session times and the tokens it allows, and a user of
another site is sent on to that site.

The address of the client is always the address the request comes
from, never one the request names: a client with addresses only takes
requests from there. restd checks that itself (check_client_address()):
authd takes the address only to find a client when none is named, and
FreeRADIUS holds its clients to their addresses on its own.

A MAC address as username and password (MAB) is for switches over
RADIUS. A MAC is no secret, so restd does not take it as a login.

verify answers with the SLP of the session it made. logout sends the
SLP back and ends that session. It is a logout only (sso_logout), never
a login, and it is not counted as a failed login.

verify_mschap is MS-CHAPv2 for a program that ends it itself, e.g. a
VPN server: it sends what the client sent, and gets what the server
answers (the authenticator response and the MPPE keys), from the same
code as the RADIUS module (mschap.mschapv2_server_reply()). The NT key
authd gives for that stays in restd: for a static password it is the
hash of a hash of the password, to be guessed offline.
"""
import os
import ipaddress

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import config
from otpme.lib import mschap
from otpme.lib import connections
from otpme.lib.rest import API_PREFIX

from otpme.lib.exceptions import *

# The type in the URL of these commands.
AUTH_TYPE = "auth"
# The fields of each command, and if a field must be there.
AUTH_FIELDS = {
        'verify'    : {
                    'username'  : True,
                    'password'  : True,
                    'otp'       : False,
                    'client'    : False,
                    },
        'logout'    : {
                    'username'  : True,
                    'slp'       : True,
                    'client'    : False,
                    },
        'verify_mschap' : {
                    'username'          : True,
                    'auth_challenge'    : True,
                    'peer_challenge'    : True,
                    'nt_response'       : True,
                    'client'            : False,
                    },
        }
# The MS-CHAPv2 fields: hex, of this many bytes (RFC 2759).
MSCHAP_FIELD_BYTES = {
        'auth_challenge'    : 16,
        'peer_challenge'    : 16,
        'nt_response'       : 24,
        }
# The command of authd for each of ours.
AUTHD_COMMANDS = {
        'verify'        : "verify",
        'logout'        : "verify",
        'verify_mschap' : "verify_mschap",
        }
# The message of authd for a logout that ended the session.
LOGOUT_OK = "SESSION_LOGOUT_OK"
# The message of authd for a MAC address that was taken (MAB).
AUTH_OK_MAC = "AUTH_OK_MAC"

HTTP_OK = 200
HTTP_BAD_REQUEST = 400
HTTP_NOT_FOUND = 404
HTTP_FAILED = 422
HTTP_UNAVAILABLE = 503

def is_auth_command(object_type):
    return object_type == AUTH_TYPE

def get_authd_conn():
    """ A connection to the authd of this node, over its socket. """
    return connections.get("authd",
                        realm=config.realm,
                        site=config.site,
                        socket_uri=config.authd_socket_path,
                        local_socket=True,
                        use_ssl=False,
                        auto_auth=False,
                        auto_preauth=False,
                        handle_host_auth=False,
                        handle_user_auth=False,
                        encrypt_session=False,
                        interactive=False,
                        ping=False,
                        timeout=60)

def get_auth_message(auth_response):
    """ The message of an authd response: a dict when the request
    worked, else often the message alone. """
    if isinstance(auth_response, dict):
        message = auth_response.get('message')
        if message is None:
            return ""
        return str(message)
    if auth_response:
        return str(auth_response)
    return ""

def answer(http_status, status, output="", error=None, data=None):
    body = {'status': status, 'output': output}
    if error is not None:
        body['error'] = error
    if data is not None:
        body['data'] = data
    return http_status, body

def get_fields(command, body):
    """ The fields of the request, checked. Raises ValueError. """
    if not isinstance(body, dict):
        raise ValueError(_("The request needs a JSON object."))
    fields = AUTH_FIELDS[command]
    for name in body:
        if name not in fields:
            msg = _("Unknown field: {name}")
            raise ValueError(msg.format(name=name))
    values = {}
    for name, required in fields.items():
        value = body.get(name)
        if value is None:
            if required:
                msg = _("Missing field: {name}")
                raise ValueError(msg.format(name=name))
            continue
        if not isinstance(value, str):
            msg = _("Field needs a string: {name}")
            raise ValueError(msg.format(name=name))
        # An empty one says nothing, for authd it is no password.
        if not value:
            if required:
                msg = _("Missing field: {name}")
                raise ValueError(msg.format(name=name))
            continue
        values[name] = value
    return values

def get_mschap_values(values):
    """ The MS-CHAPv2 fields as bytes, checked. Raises ValueError. """
    result = {}
    for name, length in MSCHAP_FIELD_BYTES.items():
        try:
            value = bytes.fromhex(values[name])
        except ValueError:
            value = None
        if value is None or len(value) != length:
            msg = _("Field needs {length} bytes in hex: {name}")
            raise ValueError(msg.format(length=length, name=name))
        result[name] = value
    return result

def mschap_answer(values, mschap_values, auth_response):
    """ The data of a verify_mschap that worked: what the server sends
    the client, and the MPPE keys of the server. None without the NT key
    of authd. """
    nt_key = auth_response.get('nt_key')
    if not nt_key:
        return None
    try:
        nt_key = bytes.fromhex(nt_key)
    except (TypeError, ValueError):
        return None
    authenticator_response, \
    send_key, \
    recv_key = mschap.mschapv2_server_reply(mschap_values['nt_response'],
                                            mschap_values['peer_challenge'],
                                            mschap_values['auth_challenge'],
                                            values['username'],
                                            password_hash_hash=nt_key)
    return {
            'slp'                       : auth_response.get('slp'),
            'authenticator_response'    : authenticator_response,
            'mppe_send_key'             : send_key.hex(),
            'mppe_recv_key'             : recv_key.hex(),
            }

def get_client(name):
    """ The client of our site with this name, or None. """
    from otpme.lib import backend
    return backend.get_object(object_type="client",
                            realm=config.realm,
                            site=config.site,
                            name=name)

def address_matches(client_ip, address):
    """ If client_ip is the address, or in the network, of a client. An
    IPv4 address that comes as IPv6 (::ffff:a.b.c.d) is the IPv4 one. """
    try:
        ip = ipaddress.ip_address(client_ip)
    except ValueError:
        return client_ip == address
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    try:
        network = ipaddress.ip_network(address, strict=False)
    except ValueError:
        return client_ip == address
    return ip in network

def check_client_address(client_name, client_ip, get_client=get_client):
    """ If the named client takes requests from client_ip. One without
    addresses takes them from everywhere. A client that does not exist
    is left to authd, which says so. """
    client = get_client(client_name)
    if not client:
        return True
    if not client.addresses:
        return True
    for address in client.addresses:
        if address_matches(client_ip, address):
            return True
    return False

def run_auth(command, body, client_ip, get_conn=None, get_client=get_client):
    """ Send an auth request of a user to authd.

    client_ip is the address the request came from.

    Returns (HTTP status, JSON body).
    """
    if get_conn is None:
        get_conn = get_authd_conn
    logger = config.logger
    if command not in AUTH_FIELDS:
        msg = _("Unknown command: {type} {command}")
        msg = msg.format(type=AUTH_TYPE, command=command)
        return answer(HTTP_NOT_FOUND, False, error=msg)
    try:
        values = get_fields(command, body)
        mschap_values = None
        if command == "verify_mschap":
            mschap_values = get_mschap_values(values)
    except ValueError as e:
        return answer(HTTP_BAD_REQUEST, False, error=str(e))

    command_args = {
                'username'  : values['username'],
                'client_ip' : client_ip,
                }
    if 'client' in values:
        if not check_client_address(values['client'], client_ip,
                                    get_client=get_client):
            log_msg = _("REST auth request refused: Client does not take requests from this address: {client}: {address}", log=True)[1]
            log_msg = log_msg.format(client=values['client'], address=client_ip)
            logger.warning(log_msg)
            # Like a failed login: the log says why, see otpme-restd(8).
            msg = _("Authentication failed.")
            return answer(HTTP_FAILED, False, error=msg)
        command_args['client'] = values['client']
    if command == "verify":
        # Password and OTP the way a login prompt takes them.
        command_args['password'] = values['password'] + values.get('otp', "")
    elif command == "verify_mschap":
        # What the RADIUS module sends: the challenge the NT response
        # was made for, and the NT response.
        challenge = mschap.challenge_hash(mschap_values['peer_challenge'],
                                        mschap_values['auth_challenge'],
                                        values['username'])
        command_args['mschap_challenge'] = challenge.hex()
        command_args['mschap_response'] = mschap_values['nt_response'].hex()
    else:
        command_args['password'] = values['slp']
        command_args['sso_logout'] = True

    conn = None
    try:
        conn = get_conn()
        status, \
        status_code, \
        auth_response, \
        binary_data = conn.send(AUTHD_COMMANDS[command], command_args)
    except Exception as e:
        log_msg = _("Failed to get authd connection: {error}", log=True)[1]
        log_msg = log_msg.format(error=e)
        logger.critical(log_msg)
        msg = _("The auth service is not reachable.")
        return answer(HTTP_UNAVAILABLE, False, error=msg)
    finally:
        if conn is not None:
            conn.close()

    message = get_auth_message(auth_response)
    if command == "logout":
        # A logout fails as a login, the message says if it worked.
        if message == LOGOUT_OK:
            return answer(HTTP_OK, True, output=message)
        return answer(HTTP_FAILED, False, error=message)

    if status is True and message == AUTH_OK_MAC:
        log_msg = _("REST auth request refused: MAC authentication is for RADIUS only: {username}", log=True)[1]
        log_msg = log_msg.format(username=values['username'])
        logger.warning(log_msg)
        msg = _("Authentication failed.")
        return answer(HTTP_FAILED, False, error=msg)
    if status is True and isinstance(auth_response, dict):
        if command == "verify_mschap":
            data = mschap_answer(values, mschap_values, auth_response)
            if data is None:
                log_msg = _("REST auth request failed: authd sent no NT key: {username}", log=True)[1]
                log_msg = log_msg.format(username=values['username'])
                logger.warning(log_msg)
                msg = _("Authentication failed.")
                return answer(HTTP_FAILED, False, error=msg)
            return answer(HTTP_OK, True, output=message, data=data)
        data = {'slp': auth_response.get('slp')}
        return answer(HTTP_OK, True, output=message, data=data)
    if not message:
        message = _("Authentication failed.")
    return answer(HTTP_FAILED, False, error=message)

# The answers of the commands, for the OpenAPI document.
AUTH_RESPONSES = (
        ("200", "The user is authenticated, or logged out."),
        ("400", "The request does not fit the command."),
        ("401", "No valid JWT."),
        ("422", "The authentication or the logout failed."),
        ("503", "The auth service is not reachable."),
        )

AUTH_HELP = {
        'verify'        : "Verify the password or OTP of a user for a client, as RADIUS does. Gives the SLP of the session.",
        'logout'        : "End the session of a user with its SLP.",
        'verify_mschap' : "Verify an MS-CHAPv2 response of a user for a client, as RADIUS does. Gives the authenticator response, the MPPE keys and the SLP of the session.",
        }
# What a command that worked gives in "data".
AUTH_DATA = {
        'verify'        : ('slp',),
        'verify_mschap' : ('slp', 'authenticator_response',
                            'mppe_send_key', 'mppe_recv_key'),
        }

def build_openapi_paths(response_schema):
    """ The paths of the auth commands in the OpenAPI document. """
    paths = {}
    for command, fields in AUTH_FIELDS.items():
        properties = {}
        required = []
        for name, is_required in fields.items():
            properties[name] = {'type': "string"}
            if is_required:
                required.append(name)
        body_schema = {
                'type'                  : "object",
                'properties'            : properties,
                'additionalProperties'  : False,
                'required'              : required,
                }
        responses = {}
        for code, text in AUTH_RESPONSES:
            schema = response_schema
            if command in AUTH_DATA and code == "200":
                data_properties = {}
                for name in AUTH_DATA[command]:
                    data_properties[name] = {'type': "string"}
                schema = {
                    'type'          : "object",
                    'properties'    : dict(response_schema['properties'],
                                        data={
                                            'type'          : "object",
                                            'properties'    : data_properties,
                                            }),
                    }
            responses[code] = {
                    'description'   : text,
                    'content'       : {'application/json': {'schema': schema}},
                    }
        paths[f"{API_PREFIX}/{AUTH_TYPE}/{command}"] = {
                'post'  : {
                    'summary'       : AUTH_HELP[command],
                    'operationId'   : f"{AUTH_TYPE}_{command}",
                    'tags'          : [AUTH_TYPE],
                    'requestBody'   : {
                            'required'  : True,
                            'content'   : {'application/json': {'schema': body_schema}},
                            },
                    'responses'     : responses,
                    },
                }
    return paths

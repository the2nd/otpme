# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" The Flask app of restd.

    POST /api/v1/<type>/<command>   run a command, JSON in and out
    POST /api/v1/auth/verify        auth request of a user (userauth.py)
    POST /api/v1/auth/logout        end its session with the SLP
    GET  /api/v1/openapi.json       what there is, as OpenAPI 3.1

A command needs "Authorization: Bearer <JWT>" of a jwt token (see
auth.py). The OpenAPI document does not: it says what the man pages
say.
"""
import os

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from flask import Flask
from flask import jsonify
from flask import request

from otpme.lib import config
from otpme.lib.rest import auth
from otpme.lib.rest import schema
from otpme.lib.rest import handler
from otpme.lib.rest import userauth
from otpme.lib.rest import API_PREFIX

from otpme.lib.exceptions import *

# The largest request we read: a photo is the largest thing a REST
# command takes.
MAX_REQUEST_SIZE = 16 * 1024 * 1024

app = Flask("otpme-rest")
app.config['MAX_CONTENT_LENGTH'] = MAX_REQUEST_SIZE
# Answers in the order we build them, not sorted.
app.json.sort_keys = False

def answer(http_status, body):
    response = jsonify(body)
    response.status_code = http_status
    if http_status == 401:
        response.headers['WWW-Authenticate'] = 'Bearer realm="otpme"'
    return response

@app.errorhandler(404)
def not_found(_error):
    return answer(404, {'status': False, 'error': "Not found."})

@app.errorhandler(405)
def not_allowed(_error):
    return answer(405, {'status': False, 'error': "Method not allowed."})

@app.errorhandler(413)
def too_large(_error):
    return answer(413, {'status': False, 'error': "Request too large."})

@app.route(f"{API_PREFIX}/openapi.json", methods=["GET"])
def openapi():
    return answer(200, schema.build_openapi())

@app.route(f"{API_PREFIX}/<object_type>/<command>", methods=["POST"])
def run(object_type, command):
    logger = config.logger
    client = request.remote_addr
    jwt_string = auth.get_bearer(request.headers.get("Authorization"))
    if jwt_string is None:
        return answer(401, {'status': False, 'error': "Missing JWT."})
    try:
        token, user = auth.authenticate(jwt_string)
    except auth.RestAuthFailed as e:
        # Why goes to the log, not to whoever sent it.
        log_msg = _("REST request refused: {client}: {error}", log=True)[1]
        log_msg = log_msg.format(client=client, error=e)
        logger.warning(log_msg)
        return answer(401, {'status': False, 'error': "Invalid JWT."})

    body = request.get_json(silent=True)
    if body is None:
        body = {}
        if request.get_data():
            return answer(400, {'status': False,
                                'error': "The request needs a JSON object."})

    log_msg = _("REST request: {client}: {token}: {type} {command}", log=True)[1]
    log_msg = log_msg.format(client=client, token=token.rel_path,
                            type=object_type, command=command)
    logger.info(log_msg)

    config.auth_token = token
    config.auth_user = user
    config.auth_session = None
    config.org_auth_token = None
    try:
        # An auth request of a user, for authd (userauth.py).
        if userauth.is_auth_command(object_type):
            http_status, response = userauth.run_auth(command, body, client)
        else:
            http_status, response = handler.run_command(object_type, command,
                                                    body, token=token)
    except Exception as e:
        config.raise_exception()
        log_msg = _("REST command failed: {type} {command}: {error}", log=True)[1]
        log_msg = log_msg.format(type=object_type, command=command, error=e)
        logger.critical(log_msg, exc_info=True)
        http_status = 500
        response = {'status': False, 'error': "Internal error."}
    finally:
        config.auth_token = None
        config.auth_user = None
    return answer(http_status, response)

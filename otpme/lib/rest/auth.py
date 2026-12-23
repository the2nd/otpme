# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" Who sends a REST request.

A jwt token, by the JWT it was given (see token/jwt/jwt.py), and only
one that may use mgmtd: in the access group MGMT, directly or through
a role, like every token that logs in to mgmtd.
"""
import os

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import config
from otpme.lib import backend

from otpme.lib.exceptions import *

class RestAuthFailed(OTPmeException):
    """ The request does not come from a token that may send it. The
    message is for the log: the client gets no reason. """
    pass

def get_bearer(authorization):
    """ The JWT out of an Authorization header, None if there is none. """
    if not authorization:
        return None
    try:
        scheme, value = authorization.split(None, 1)
    except ValueError:
        return None
    if scheme.lower() != "bearer":
        return None
    value = value.strip()
    if not value:
        return None
    return value

def authenticate(jwt_string):
    """ The token and its user a JWT stands for.

    Returns (token, user). Raises RestAuthFailed.
    """
    from otpme.lib.token.jwt.jwt import verify_jwt
    try:
        token = verify_jwt(jwt_string)
    except OTPmeException as e:
        raise RestAuthFailed(str(e)) from None
    user = backend.get_object(object_type="user", uuid=token.owner_uuid)
    if not user:
        msg = _("Token without user: {token}")
        msg = msg.format(token=token.rel_path)
        raise RestAuthFailed(msg)
    result = backend.search(object_type="accessgroup",
                            attribute="name",
                            value=config.mgmt_access_group,
                            realm=config.realm,
                            site=config.site,
                            return_type="instance")
    if not result:
        msg = _("Unknown access group: {access_group}")
        msg = msg.format(access_group=config.mgmt_access_group)
        raise RestAuthFailed(msg)
    access_group = result[0]
    if not access_group.enabled:
        msg = _("Access group disabled: {access_group}")
        msg = msg.format(access_group=access_group.name)
        raise RestAuthFailed(msg)
    # Like a login to mgmtd (AuthHandler): a parent group counts too.
    if not access_group.is_assigned_token(token.uuid,
                                        check_parent_groups=True):
        msg = _("Token not valid for access group {access_group}: {token}")
        msg = msg.format(access_group=access_group.name, token=token.rel_path)
        raise RestAuthFailed(msg)
    return token, user

# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import config
from otpme.lib import script
from otpme.lib import backend
from otpme.lib.encoding.base import decode

from otpme.lib.exceptions import *

logger = config.logger

def run(script_uuid, options, username, otp, phone_number=None, mail=None,
    push_type=None, token_uuid=None, script_type=None, user=None, group=None,
    groups=None, notice=None, **kwargs):
    """ Run push script to deliver OTP to user. """
    # Create dictionary with variables that will be passed to delivery script.
    variables = {}
    variables["username"] = username
    variables["otp"] = otp
    variables["phone_number"] = phone_number
    variables["mail"] = mail

    result = backend.search(object_type="script",
                            attribute="uuid",
                            value=script_uuid,
                            return_type="instance",
                            realm=config.realm,
                            site=config.site)
    if not result:
        msg = _("Unable to get push script: {uuid}")
        msg = msg.format(uuid=script_uuid)
        raise OTPmeException(msg)

    s = result[0]
    script_path = s.rel_path
    _script = decode(s.script, "base64")
    script_signatures = s.signatures

    # The access data of the gateway. Only in the environment and not in
    # the variables: those may be used as arguments, which anybody sees.
    script_env = os.environ.copy()
    # No option: the tokens there are have theirs stored.
    if push_type:
        script_env["PUSH_TYPE"] = push_type
    # A text for the user instead of an OTP (a new push address). In the
    # environment, so that a token's own script options need no change.
    # Not from our environment: OTP and NOTICE are for this one call.
    script_env.pop("NOTICE", None)
    if notice:
        script_env["NOTICE"] = notice
    token = None
    if token_uuid:
        token = backend.get_object(object_type="token", uuid=token_uuid)
    if token:
        script_env.update(token.get_api_env(s.uuid))

    # Run push script.
    script_returncode, \
    script_stdout, \
    script_stderr, \
    script_pid = script.run(script_type="push_script",
                            script_path=script_path,
                            options=options,
                            script=_script,
                            variables=variables,
                            script_env=script_env,
                            signatures=script_signatures,
                            user=user, group=group,
                            groups=groups,
                            call=False)
    # Check push script returncode.
    if script_returncode != 0:
        msg = _("Push script failed: {error}")
        msg = msg.format(error=script_stderr)
        raise OTPmeException(msg)

    return True

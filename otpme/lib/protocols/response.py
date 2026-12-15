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

from otpme.lib.protocols import message
from otpme.lib.protocols import status_codes

from otpme.lib.exceptions import *

def build_response(status, data, cipher=None, compress=True,
    binary_data=None):
    """ Build response (wire format: protocols/message.py). <cipher> is
    the SessionCipher of an encrypted connection. """
    response = {'data':data}
    # Build response.
    if status is True:
        response['status_code'] = status_codes.OK
    elif status is None:
        response['status_code'] = status_codes.ABORT
    elif status is False:
        response['status_code'] = status_codes.ERR
    else:
        response['status_code'] = status
    return message.pack(response,
                        binary_data=binary_data,
                        cipher=cipher,
                        compress=compress)

def decode_response(response, cipher=None):
    """ Decode response. Returns (status_code, data, binary_data). """
    try:
        response, binary_data = message.unpack(response, cipher=cipher)
    except Exception as e:
        msg = _("Failed to decode response: {error}")
        msg = msg.format(error=e)
        raise OTPmeException(msg) from e
    if not isinstance(response, dict):
        msg = "Invalid response: Not a dict"
        raise OTPmeException(msg)
    try:
        data = response['data']
    except Exception:
        msg = "Invalid response: Data is missing"
        raise OTPmeException(msg) from None
    try:
        status_code = response['status_code']
    except Exception:
        msg = "Invalid response: Status code missing"
        raise OTPmeException(msg) from None
    return status_code, data, binary_data

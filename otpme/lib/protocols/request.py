# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib.protocols import message

from otpme.lib.exceptions import *

def build_request(command, command_args=None, cipher=None, compress=True,
    binary_data=None):
    """ Build request (wire format: protocols/message.py). <cipher> is
    the SessionCipher of an encrypted connection. """
    if command_args is None:
        command_args = {}
    request = {
            'command'       : command,
            'command_args'  : command_args,
            }
    return message.pack(request,
                        binary_data=binary_data,
                        cipher=cipher,
                        compress=compress)

def decode_request(request, cipher=None):
    """ Decode request. Returns (command, command_args, binary_data). """
    try:
        request, binary_data = message.unpack(request, cipher=cipher)
    except Exception as e:
        msg = _("Failed to decode request: {e}")
        msg = msg.format(e=e)
        raise OTPmeException(msg) from e
    if not isinstance(request, dict):
        msg = "Received invalid request: Not a dict"
        raise OTPmeException(msg)
    # Get command and args.
    try:
        command = request['command']
    except Exception:
        msg = "Received invalid request: Command is missing"
        raise OTPmeException(msg) from None
    try:
        command_args = request['command_args']
    except Exception:
        msg = "Received invalid request: Command args missing"
        raise OTPmeException(msg) from None
    return command, command_args, binary_data

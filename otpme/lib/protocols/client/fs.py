# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import json
import struct

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib.protocols.message import FS_AAD_LABEL
from otpme.lib.protocols.message import wrap as wrap_frame
from otpme.lib.protocols.message import unwrap as unwrap_frame
from otpme.lib.protocols.otpme_client import OTPmeClient1

from otpme.lib.exceptions import *

REGISTER_BEFORE = []
REGISTER_AFTER = []

class OTPmeFsClient1(OTPmeClient1):
    """ Class that implements fs client. """
    def build_request(self, command, command_args=None, binary_data=None,
        cipher=None, **kwargs):
        """ Build request using json. Encrypted as one message once the
        connection has a cipher (protocols/message.py). """
        if command_args is None:
            command_args = {}
        if command.startswith("fsop_"):
            packed_request = command_args['method_data']
        else:
            # Pack request as JSON. The header below counts bytes, so
            # encode it.
            request_data = {
                    'command'       : command,
                    'command_args'  : command_args,
                    }
            packed_request = json.dumps(request_data,
                                        separators=(',', ':')).encode()

        if binary_data is None:
            binary_data = b''

        # Simple binary header (8 bytes total):
        # - packed_data_length: 4 bytes (>I)
        # - binary_length: 4 bytes (>I)
        header_bytes = struct.pack('>II', len(packed_request), len(binary_data))

        request = b"".join((header_bytes, packed_request, binary_data))

        return wrap_frame(request, cipher=cipher, label=FS_AAD_LABEL)

    def decode_response(self, response, cipher=None, **kwargs):
        """ Decode OTPme response using json. """
        response = unwrap_frame(response, cipher=cipher, label=FS_AAD_LABEL)

        # Parse simple binary header (8 bytes total):
        # - packed_data_length: 4 bytes (>I)
        # - binary_length: 4 bytes (>I)
        packed_data_length, binary_length = struct.unpack('>II', response[:8])

        # Extract data sections
        packed_start = 8
        packed_end = packed_start + packed_data_length
        binary_start = packed_end
        binary_end = binary_start + binary_length

        if binary_end > len(response):
            msg = _("Invalid response: shorter than its header says.")
            raise OTPmeException(msg)

        # Extract packed data and binary data
        # An encrypted response is a memoryview, which json.loads() does
        # not take.
        packed_data = bytes(response[packed_start:packed_end])
        binary_data = bytes(response[binary_start:binary_end])

        # Unpack response from JSON.
        try:
            response_data = json.loads(packed_data)
        except Exception as e:
            msg = _("Failed to decode json response: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        # Extract status code and data
        try:
            status_code = response_data['status_code']
            data = response_data['data']
        except KeyError as e:
            msg = _("Invalid response: Missing field {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        return status_code, data, binary_data

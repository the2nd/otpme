# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import ssl
import socket
import errno

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import config
from otpme.lib.socket.send_recv1 import send
from otpme.lib.socket.send_recv1 import recv
from otpme.lib.socket.send_recv1 import sendall

from otpme.lib.exceptions import *

# How much one raw read takes off the socket when the caller does not
# say. Not a limit on anything: how large a message may be is decided
# in send_recv1.recv(), which reads the length off the header and asks
# for exactly that.
#
# It matters because recv(n) allocates n: measured, recv(104857600)
# took 104857633 bytes to receive ten. The two callers that leave this
# to us are the socket protocol negotiation, on both sides of every
# connection, and what they read is "socket_protos:1" -- fifteen bytes.
RAW_RECV_SIZE = 65536

SOCKET_PROTOS = {
                    '1' : {
                            'send'      : send,
                            'recv'      : recv,
                            'sendall'   : sendall,
                        },
                    #'2' : {
                    #        'send'     : send,
                    #        'recv'     : recv,
                    #        'sendall'  : sendall,
                    #    },
                }

class SocketProtoHandler(object):
    def __init__(self, side, connection):
        self.send_handler = None
        self.recv_handler = None
        self.sendall_handler = None
        self.connection = connection
        self.side = side

    def encode_data_for_sending(self, data, encode="utf-8"):
        """ Encode data for sending. """
        # We need to send data as bytes().
        encode_data = False
        if isinstance(data, str):
            encode_data = True

        if encode_data:
            data = data.encode(encode)

        if not isinstance(data, bytes):
            msg = _("Unable to encode data for sending: {data_type}")
            msg = msg.format(data_type=type(data))
            raise OTPmeException(msg)
        return data

    def raw_send(self, data):
        """ Actually send data. """
        # https://docs.python.org/2/howto/sockets.html
        totalsent = 0
        first_loop = True
        data = self.encode_data_for_sending(data)
        data_len = len(data)
        while totalsent < data_len:
            try:
                sent = self.connection.send(data[totalsent:])
            except Exception as e:
                if first_loop:
                    msg = "Connection closed by peer"
                    first_loop = False
                else:
                    msg = "Connection closed while sending data"
                raise ConnectionQuit(msg) from e
            if sent == 0:
                raise OTPmeException("Broken connection while sending data.")
            totalsent = totalsent + sent
        return totalsent

    def raw_recv(self, recv_buffer=RAW_RECV_SIZE):
        """ Actually receive data. """
        # Restart data receiving on EINTR.
        # https://stackoverflow.com/questions/14136195/what-is-the-proper-way-to-handle-in-python-ioerror-errno-4-interrupted-syst
        try:
            data = self.connection.recv(recv_buffer)
        except socket.timeout as e:
            raise ConnectionTimeout(_("Connection timed out.")) from e
        except ssl.SSLError as e:
            if e.errno != errno.EINTR:
                msg = _("SSL error: {error}")
                msg = msg.format(error=e)
                raise OTPmeException(msg) from e
            data = self.connection.recv(recv_buffer)
        except socket.error as e:
            if e.errno != errno.EINTR:
                raise
            data = self.connection.recv(recv_buffer)
        except IOError as e:
            if e.errno != errno.EINTR:
                raise
            data = self.connection.recv(recv_buffer)
        # Handle socket quit command (see listen.py/connect.py).
        if len(data) == 4:
            try:
                command = data.decode()
            except UnicodeDecodeError:
                command = None
            if command:
                command = command.strip()
                if command == "quit":
                    msg = "Remote site closed connection."
                    raise ConnectionQuit(msg)
        return data

    def raw_recv_into(self, view):
        """ Receive into <view> (a memoryview), as much as there is up to
        its size. Returns how much, 0 when the peer closed.

        For the body of a message, see send_recv1.recv(): raw_recv(n)
        allocates n each time and TLS gives one record of 16 KB at most,
        so the rest of a message of 16 MB was allocated a thousand
        times, and what came was copied once more. Measured with Python
        TLS from the backup server to a host: 65 MiB/s with recv(n),
        111 MiB/s with recv_into(), the speed of the link (2026-12-12).

        No "quit" here: that is a message of its own, the 4 bytes come
        where a header would, see raw_recv(). Four bytes of a body that
        read "quit" were taken for one.
        """
        try:
            return self.connection.recv_into(view)
        except socket.timeout as e:
            raise ConnectionTimeout(_("Connection timed out.")) from e
        except ssl.SSLError as e:
            if e.errno != errno.EINTR:
                msg = _("SSL error: {error}")
                msg = msg.format(error=e)
                raise OTPmeException(msg) from e
            return self.connection.recv_into(view)
        except socket.error as e:
            if e.errno != errno.EINTR:
                raise
            return self.connection.recv_into(view)

    def raw_sendall(self, data):
        """ Actually send all data. """
        data = self.encode_data_for_sending(data)
        self.connection.sendall(data)

    def negotiate_socket_protocol_client(self):
        """ Negotiate socket protocol. """
        # Send supported protocols to peer.
        request = f"socket_protos:{','.join(SOCKET_PROTOS)}"
        try:
            self.raw_send(request)
        except Exception as e:
            msg = _("Error sending socket protocol negotiation: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        # Get response.
        try:
            response = self.raw_recv()
        except Exception as e:
            msg = _("Error receiving socket protocol negotiation: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        response = response.decode()
        # Handle quit message (e.g. remote site wants to close connection).
        if len(response) == 4:
            try:
                command = response.decode()
            except UnicodeDecodeError:
                command = None
            if command:
                command = command.strip()
                if command == "quit":
                    msg = (_("Socket protocol negotiation ended by peer."))
                    raise ConnectionQuit(msg)
        # Check if we got ACK from peer.
        if not response.startswith("socket_proto:"):
            msg = _("Unknown socket protocol response from peer: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg)
        # Set handler.
        try:
            socket_proto = response.split(":")[1]
            self.send_handler = SOCKET_PROTOS[socket_proto]['send']
            self.recv_handler = SOCKET_PROTOS[socket_proto]['recv']
            self.sendall_handler = SOCKET_PROTOS[socket_proto]['sendall']
        except Exception:
            msg = _("Received invalid socket protocol from peer: {response}")
            msg = msg.format(response=response)
            raise OTPmeException(msg) from None

    def negotiate_socket_protocol_server(self):
        """ Negotiate socket protocol. """
        # Receive protocol negotiation request
        try:
            proto_neg_req = self.raw_recv()
        except ConnectionTimeout:
            # Let it through: a client that connects and then says
            # nothing at all times out right here, before it ever names
            # a protocol. Wrapped in something generic it would reach
            # the connection handler as an error, and hanging up on an
            # idle client is not one.
            raise
        except Exception as e:
            msg = ("Failed to receive protocol negotiation.")
            raise OTPmeException(msg) from e
        proto_neg_req = proto_neg_req.decode()
        try:
            client_socket_protos = proto_neg_req.split(":")[1].split(",")
        except Exception:
            msg = "Received invalid protocol string."
            raise ConnectionQuit(msg) from None
        socket_proto = None
        for x in sorted(SOCKET_PROTOS):
            if x in client_socket_protos:
                socket_proto = x
        if socket_proto is None:
            request = "quit"
            try:
                self.raw_send(request)
            except Exception as e:
                msg = ("Failed to send protocol negotiation quit command.")
                raise OTPmeException(msg) from e
            msg = "Socket protocol negotiation failed."
            raise ConnectionQuit(msg)
        # Send protocol to use to peer.
        request = f"socket_proto:{socket_proto}"
        try:
            self.raw_send(request)
        except Exception as e:
            msg = ("Failed to send protocol negotiation.")
            raise OTPmeException(msg) from e
        try:
            self.send_handler = SOCKET_PROTOS[socket_proto]['send']
            self.recv_handler = SOCKET_PROTOS[socket_proto]['recv']
            self.sendall_handler = SOCKET_PROTOS[socket_proto]['sendall']
        except Exception:
            msg = "Failed to load socket protocol."
            raise OTPmeException(msg) from None

    def send(self, data):
        """ Function to handle data sending through socket connection. """
        # Get socket protocol handler.
        if not self.send_handler:
            if self.side == "client":
                self.negotiate_socket_protocol_client()
        # Now send data.
        if config.debug_level("net_traffic") > 0:
            print(f"SEND: {data}")
        if self.send_handler:
            return self.send_handler(self, data)
        return self.raw_send(data)

    def sendall(self, data):
        """ Function to handle data sending through socket connection. """
        # Get socket protocol handler.
        if not self.sendall_handler:
            if self.side == "client":
                self.negotiate_socket_protocol_client()
        # Now send data.
        if config.debug_level("net_traffic") > 0:
            print(f"SEND: {data}")
        if self.sendall_handler:
            return self.sendall_handler(self, data)
        return self.raw_sendall(data)

    def recv(self, **kwarg):
        """ Function to handle data receiving through socket connection. """
        if not self.recv_handler:
            if self.side == "server":
                self.negotiate_socket_protocol_server()
        if self.recv_handler:
            received = self.recv_handler(self, **kwarg)
        else:
            received = self.raw_recv(**kwarg)
        if config.debug_level("net_traffic") > 0:
            print(f"RECV: {received}")
        return received

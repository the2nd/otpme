# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" The gunicorn worker of restd: gthread with time limits.

restd has one thread per worker (see restd.py), and gthread reads a
request in that thread with a blocking socket that has no timeout. A
client that opened a connection and sent nothing, or a byte now and
then, held the thread for as long as it liked, and four of them held
all of restd, before any JWT was looked at (review 2026-12-23).

Two limits now:

- The TLS handshake, the request line and the headers must be there
  within REQUEST_HEAD_TIMEOUT. That is all that is read before the JWT
  is checked, so a client without one is gone after that.
- No read or write on the socket waits longer than SOCKET_TIMEOUT. The
  body is read after the JWT, and a command that runs long does not
  read or write the socket while it runs.
"""
import os
import socket
import threading

from gunicorn.workers.gthread import ThreadWorker

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

# Seconds for the TLS handshake, the request line and the headers.
REQUEST_HEAD_TIMEOUT = 10
# Seconds one read or write on the socket may wait.
SOCKET_TIMEOUT = 30

class HeadDeadline(object):
    """ The request parser of a connection: each request it gives must be
    read within <timeout>, or the socket is shut down.

    The thread that reads is blocked in recv(), so the timer shuts the
    socket down from the side: recv() then gets EOF, and gthread ends the
    connection as one the client closed. shutdown() of the socket itself,
    not of the TLS layer, which belongs to the thread that reads.
    """
    def __init__(self, conn, parser, timeout):
        self.conn = conn
        self.parser = parser
        self.timeout = timeout
        self.lock = threading.Lock()
        self.reading = False

    def __iter__(self):
        return self

    def __next__(self):
        timer = threading.Timer(self.timeout, self.expire)
        timer.daemon = True
        with self.lock:
            self.reading = True
        timer.start()
        try:
            return next(self.parser)
        finally:
            # A timer that fires now must not end a request that was
            # read in time.
            with self.lock:
                self.reading = False
            timer.cancel()

    def expire(self):
        with self.lock:
            if not self.reading:
                return
            try:
                socket.socket.shutdown(self.conn.sock, socket.SHUT_RDWR)
            except OSError:
                pass

class RestThreadWorker(ThreadWorker):
    """ gthread with the limits above. """
    def enqueue_req(self, conn):
        # init() makes the socket blocking again for each request of a
        # connection, and so takes the timeout away.
        conn.init()
        conn.sock.settimeout(SOCKET_TIMEOUT)
        if not isinstance(conn.parser, HeadDeadline):
            conn.parser = HeadDeadline(conn, conn.parser, REQUEST_HEAD_TIMEOUT)
        fs = self.tpool.submit(self.handle, conn)
        self._wrap_future(fs, conn)

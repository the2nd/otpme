# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import log
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import multiprocessing
from otpme.lib.protocols import status_codes
from otpme.lib.daemon.otpme_daemon import OTPmeDaemon

from otpme.lib.exceptions import *

REGISTER_BEFORE = ['otpme.lib.daemon.controld']
REGISTER_AFTER = []

def register():
    """ Register OTPme daemon. """
    config.register_otpme_daemon("authd")
    multiprocessing.register_shared_dict("fido2_auth_states")
    # An answered tiqr login waiting for the browser to collect it.
    # The phone posts to whichever node the load balancer picks and the
    # browser polls from somewhere else entirely, so the answer is
    # handed to the other nodes the same way the WebAuthn states are.
    multiprocessing.register_shared_dict("tiqr_auth_results")
    # The OTPs otp_push tokens sent. The login with it may reach another
    # node than the one that had it sent.
    multiprocessing.register_shared_dict("otp_push_states")

class AuthDaemon(OTPmeDaemon):
    """ AuthDaemon """
    def __init__(self, *args, **kwargs):
        self.last_session_outdate = time.time()
        super().__init__(*args, **kwargs)

    def outdate_sessions(self):
        now = time.time()
        outdate_age = now - self.last_session_outdate
        if outdate_age < 60:
            return
        self.last_session_outdate = time.time()
        all_sessions = backend.get_sessions(return_type="instance")
        for session in all_sessions:
            session.exists(outdate=True)

    def _run(self, **kwargs):
        """ Start daemon loop. """
        # Setup logger.
        self.logger = log.setup_logger(pid=True)
        # Configure ourselves (e.g. certificates etc.)
        self.configure()
        # All protocols we support.
        self.protocols = config.get_otpme_protocols(self.name, server=True)
        # FIXME: where to configure max_conn?
        # Set max client connections.
        self.max_conn = 1024
        # Use pre-fork worker pool for better throughput.
        own_node = backend.get_object(uuid=config.uuid)
        self.worker_count = self.get_config_parameter(own_node,
                                                    "authd_workers")
        # A login holds its worker while the user is typing their
        # password/OTP or reaching for their smartcard, so the pool has
        # to survive everyone logging in at the same time in the
        # morning. The resident workers carry the normal load and stay
        # warm; the rest is forked while they are all busy and given
        # back afterwards.
        self.max_worker_count = self.get_config_parameter(own_node,
                                                    "authd_max_workers")
        # Connections one worker may serve at once, in threads. Only
        # used once the pool is at max_worker_count and every worker in
        # it is busy, see ListenSocket.may_serve_in_thread().
        self.worker_threads = self.get_config_parameter(own_node,
                                                    "authd_worker_threads")
        # Speedup authd by setting cache update interval.
        config.cache_update_interval = 30
        # FIXME: where to configure socket banner?
        # set socket banner.
        self.socket_banner = f"{status_codes.OK} {self.full_name} {config.my_version}"

        # Disable interactive policies (e.g. reauth).
        if "interactive" not in config.ignore_policy_tags:
            config.ignore_policy_tags.append("interactive")

        # Add default connection handler.
        try:
            self.set_connection_handler()
        except Exception as e:
            log_msg = _("Failed to set connection handler: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        # Add authd unix socket.
        self.socket_path = config.authd_socket_path
        try:
            self.add_socket(self.socket_path,
                            handler=self.conn_handler,
                            banner=self.socket_banner,
                            user=self.user,
                            group=self.group,
                            mode=0o666,
                            worker_count=self.worker_count,
                            max_worker_count=self.max_worker_count,
                            worker_threads=self.worker_threads)
        except Exception as e:
            log_msg = _("Failed to add unix socket: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)

        # Preload site RSA signing key before accepting connections (and
        # before forking client handlers). Saves ~350ms per forked child.
        try:
            from otpme.lib.classes.auth_handler import preload_site_key
            preload_site_key()
        except Exception as e:
            log_msg = _("Failed to preload site key: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)

        # Do default startup (e.g. drop privileges, listen on sockets etc.).
        self.default_startup()

        # Run in loop unitl we get a signal.
        while True:
            try:
                # Try to read daemon message.
                try:
                    sender, \
                    daemon_command, \
                    data = self.comm_handler.recv()
                #except TimeoutReached:
                #    time.sleep(0.001)
                #    continue
                except ExitOnSignal:
                    break
                except Exception as e:
                    msg, log_msg = _("Error receiving daemon message: {error}", log=True)
                    msg = msg.format(error=e)
                    log_msg = log_msg.format(error=e)
                    self.logger.critical(log_msg, exc_info=True)
                    raise OTPmeException(msg) from e

                # Check if command can be handled by parent class.
                try:
                    self._handle_daemon_command(sender, daemon_command, data)
                except UnknownCommand as e:
                    log_msg = str(e)
                    self.logger.warning(log_msg)
                except DaemonQuit:
                    break
                except DaemonReload:
                    # FIXME: get reload command via network to reload on changes of own host?
                    # Check for config changes.
                    restart = self.configure()
                    if restart:
                        break
                    self.comm_handler.send("controld", command="reload_done")
            except (KeyboardInterrupt, SystemExit):
                pass
            except Exception as e:
                log_msg = _("Unhandled error in authd: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)

            # Make sure outdated expired get removed.
            self.outdate_sessions()

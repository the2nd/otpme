# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" The REST API (see otpme/lib/rest).

Runs on the master node only, like mgmtd takes commands only there, and
is started by clusterd when this node takes the role. It listens on
port 2032 with the REST certificate of the site (rest_cert/rest_key),
which names rest_fqdn: a client that checks the name reaches the
master by it, whichever node that is.

gunicorn with gthread workers, with time limits for reading a request
(rest/worker.py). Each worker runs one command at a time:
a job sets things for the whole process (multiprocessing.job_uuid,
config.no_backend_writes), and two jobs in threads of one worker
would set them for each other.
"""
import os
import ssl
import time
import signal

from gunicorn.glogging import Logger
from gunicorn.app.base import BaseApplication

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import log
from otpme.lib import stuff
from otpme.lib import backend
from otpme.lib import config
from otpme.lib import filetools
from otpme.lib import multiprocessing
from otpme.lib.pki.cert import SSLCert
from otpme.lib.pki.utils import check_ssl_cert_key
from otpme.lib.daemon.otpme_daemon import OTPmeDaemon

from otpme.lib.exceptions import *

REGISTER_BEFORE = ['otpme.lib.daemon.controld']
REGISTER_AFTER = []

# How many commands run at the same time.
RESTD_WORKERS = 4
# How long we wait for gunicorn to go on SIGTERM before we kill it, and
# how long for it to be gone afterwards. Below what controld gives a
# daemon (DAEMON_TERMINATE_WAIT in controld.py), see httpd.py.
GUNICORN_STOP_TIMEOUT = 8
GUNICORN_KILL_TIMEOUT = 2
# How often we look whether gunicorn still runs, and how long after its
# last start we wait with the next one. It gives up after 5 seconds if
# its port is taken.
GUNICORN_CHECK_INTERVAL = 5
GUNICORN_RESTART_WAIT = 30

def register():
    """ Register OTPme daemon. """
    config.register_otpme_daemon("restd")

def post_fork(_server, _worker):
    """ A new gunicorn worker: its own DB connections, locks, cache. """
    multiprocessing.atfork(quiet=True)
    # One language for all answers: the REST API speaks English.
    config.setup_locale("en")
    # No interactive policies (authonaction): a program cannot do a
    # reauth, and the policy is set for nearly every command. The JWT
    # is what a request is checked with.
    if "interactive" not in config.ignore_policy_tags:
        config.ignore_policy_tags.append("interactive")

def worker_exit(_server, _worker):
    multiprocessing.cleanup()

class RestDaemon(OTPmeDaemon):
    """ restd """
    gunicorn_child = None
    gunicorn_started = 0
    cert_file = None
    key_file = None
    # For signal_handler(): what it must not interrupt.
    starting = False
    stopping = False
    stop_requested = False

    def signal_handler(self, _signal, frame):
        """ Handle signals """
        if _signal != 15:
            if _signal != 2:
                return
        # A child that did not set its own handler yet.
        if os.getpid() != self.pid:
            return
        # Ctrl-C comes twice: SIGINT from the terminal and SIGTERM from
        # controld. The second one must not end us while the first one
        # stops gunicorn: it was left behind that way and kept the port,
        # so no restd after it could listen (2026-12-24).
        if self.stopping:
            return
        # The same while it starts and we do not know its process yet.
        if self.starting:
            self.stop_requested = True
            return
        self.shutdown()
        # SIGINT ends us too, a SIGTERM may have come and gone by now.
        return super().signal_handler(signal.SIGTERM, frame)

    def shutdown(self):
        """ Stop gunicorn and remove what we made for it. """
        self.stopping = True
        self.stop_gunicorn()
        self.remove_cert_files()

    def start_gunicorn(self):
        """ Start gunicorn. A signal that comes meanwhile is handled
        when we know the process, see signal_handler(). """
        gunicorn_run = self.gunicorn_run

        def run():
            # Until gunicorn sets its own handlers SIGTERM ends it.
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            gunicorn_run()

        self.gunicorn_started = time.monotonic()
        self.starting = True
        try:
            self.gunicorn_child = multiprocessing.start_process(
                                                name="gunicorn-restd",
                                                target=run,
                                                new_process_group=True)
        finally:
            self.starting = False
            if self.stop_requested:
                self.signal_handler(signal.SIGTERM, None)

    def check_gunicorn(self):
        """ Start gunicorn again if it is gone, e.g. because its port
        was taken.

        Done here and not by controld: we would have to end for that,
        and controld waits for a daemon that does not answer. Nothing
        else is done in that time, the floating IP included. """
        child = self.gunicorn_child
        if child is None or child.is_alive():
            return
        if time.monotonic() - self.gunicorn_started < GUNICORN_RESTART_WAIT:
            return
        log_msg = _("gunicorn is not running (exit code {code}), starting it again.", log=True)[1]
        log_msg = log_msg.format(code=child.exitcode)
        self.logger.critical(log_msg)
        self.start_gunicorn()

    def stop_gunicorn(self):
        child = self.gunicorn_child
        if child is None:
            return
        try:
            child.terminate()
            child.join(timeout=GUNICORN_STOP_TIMEOUT)
            if child.is_alive():
                log_msg = _("gunicorn did not exit gracefully within {timeout}s; sending SIGKILL", log=True)[1]
                log_msg = log_msg.format(timeout=GUNICORN_STOP_TIMEOUT)
                self.logger.warning(log_msg)
                child.kill()
                child.join(timeout=GUNICORN_KILL_TIMEOUT)
            child.close()
        except Exception as e:
            log_msg = _("Error stopping gunicorn: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)
        # Not before it is gone, see signal_handler().
        self.gunicorn_child = None

    def remove_cert_files(self):
        for x in (self.cert_file, self.key_file):
            if x and os.path.exists(x):
                os.remove(x)

    def get_rest_cert(self):
        """ The REST certificate and key of our site, checked. """
        own_site = backend.get_object(uuid=config.site_uuid)
        if not own_site or not own_site.rest_cert or not own_site.rest_key:
            msg = _("The site has no REST certificate/key: otpme-site rest_fqdn {site} <fqdn>")
            msg = msg.format(site=config.site)
            raise OTPmeException(msg)
        try:
            check_ssl_cert_key(own_site.rest_cert, own_site.rest_key)
        except Exception as e:
            msg = _("The REST certificate and key of the site do not match.")
            raise OTPmeException(msg) from e
        return own_site.rest_cert, own_site.rest_key

    def write_cert_files(self, ssl_cert, ssl_key):
        """ The REST cert and key of the site for gunicorn. The key
        encrypted with a passphrase only we know, like httpd does.

        Both are written before the first one is put in place: a new
        certificate next to the old key is a pair no worker can load. """
        ssl_key = SSLCert(key=ssl_key).encrypt_key(passphrase=self.key_pass)
        new_files = []
        try:
            for path, content in ((self.cert_file, ssl_cert),
                                (self.key_file, ssl_key)):
                tmp = f"{path}.new"
                new_files.append((tmp, path))
                with open(tmp, "w") as fd:
                    filetools.set_fs_permissions(path=tmp, mode=0o600,
                                                recursive=False)
                    if self.user or self.group:
                        filetools.set_fs_ownership(path=tmp,
                                                user=self.user,
                                                group=self.group,
                                                recursive=False)
                    fd.write(content)
                    fd.flush()
                    os.fsync(fd.fileno())
            for tmp, path in new_files:
                os.replace(tmp, path)
        finally:
            for tmp, _path in new_files:
                if os.path.exists(tmp):
                    os.remove(tmp)

    def _run(self, **kwargs):
        """ Start daemon loop. """
        self.logger = log.setup_logger(pid=True)
        # Sets self.listen_sockets.
        self.configure()

        signal.signal(signal.SIGTERM, self.signal_handler)
        signal.signal(signal.SIGINT, self.signal_handler)

        try:
            self.ssl_cert, self.ssl_key = self.get_rest_cert()
        except OTPmeException as e:
            self.logger.critical(str(e))
            raise

        self.key_pass = stuff.gen_secret(len=32).encode()
        self.cert_file = os.path.join(config.tmp_dir, f"{stuff.gen_secret(len=32)}-restd-cert.pem")
        self.key_file = os.path.join(config.tmp_dir, f"{stuff.gen_secret(len=32)}-restd-key.pem")
        self.write_cert_files(self.ssl_cert, self.ssl_key)

        cert_file = self.cert_file
        key_file = self.key_file
        key_pass = self.key_pass
        daemon_logger = self.logger

        class GunicornApp(BaseApplication):
            def __init__(self, app, options=None):
                self.options = options or {}
                self.application = app
                super().__init__()

            def load_config(self):
                for key, value in self.options.items():
                    try:
                        self.cfg.set(key.lower(), value)
                    except AttributeError:
                        # Not in this gunicorn, see httpd.py.
                        log_msg = _("Ignoring unknown gunicorn setting: {setting}", log=True)[1]
                        log_msg = log_msg.format(setting=key)
                        daemon_logger.info(log_msg)

            def load(self):
                return self.application

        def create_ssl_context(_config, _default_ssl_context_factory):
            # Read on each worker start, so a new REST certificate
            # comes with the next worker (see reload_cert()).
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(certfile=cert_file,
                                    keyfile=key_file,
                                    password=key_pass)
            return context

        class CustomLogger(Logger):
            def __init__(self, cfg):
                super().__init__(cfg)
                self.error_log = daemon_logger
                self.access_log = daemon_logger

        binds = []
        for x in self.listen_sockets:
            binds.append(x)

        def when_ready(_server):
            # Said by gunicorn, when it has the port.
            log_msg = _("REST API listening on: {sockets}", log=True)[1]
            log_msg = log_msg.format(sockets=", ".join(binds))
            daemon_logger.info(log_msg)

        options = {
            'bind': binds,
            'workers': RESTD_WORKERS,
            # gthread with time limits for reading a request, see
            # rest/worker.py.
            'worker_class': 'otpme.lib.rest.worker.RestThreadWorker',
            'threads': 1,
            # gthread workers tell the master they live while a command
            # runs, so a long command is not killed for this.
            'timeout': 30,
            'keepalive': 5,
            'graceful_timeout': 5,
            'control_socket_disable': True,
            'certfile': cert_file,
            'keyfile': key_file,
            'ssl_context': create_ssl_context,
            'user': self.user,
            'group': self.group,
            'proc_name': 'otpme-restd',
            'logger_class': CustomLogger,
            'when_ready': when_ready,
            'post_fork': post_fork,
            'worker_exit': worker_exit,
        }

        from otpme.lib.rest.app import app
        self.gunicorn_run = GunicornApp(app, options).run
        self.start_gunicorn()

        self.__run()

    def reload_cert(self):
        """ A new REST certificate of the site: new files and new
        workers. One that is missing or does not fit its key is not
        taken, the workers keep the pair they have. """
        try:
            ssl_cert, ssl_key = self.get_rest_cert()
        except OTPmeException as e:
            log_msg = _("Certificate reload skipped: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
            return False
        if ssl_cert == self.ssl_cert and ssl_key == self.ssl_key:
            return True
        try:
            self.write_cert_files(ssl_cert, ssl_key)
            # One that is gone reads the files when it is started again,
            # see check_gunicorn().
            if self.gunicorn_child.is_alive():
                os.kill(self.gunicorn_child.pid, signal.SIGHUP)
        except Exception as e:
            log_msg = _("Certificate reload failed: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg, exc_info=True)
            return False
        # Not before it worked: the next reload compares with these, and
        # tries again if they are the old ones.
        self.ssl_cert = ssl_cert
        self.ssl_key = ssl_key
        return True

    def __run(self):
        # Notify controld that we are ready.
        self.comm_handler.send("controld", command="ready")

        log_msg = _("{full_name} started", log=True)[1]
        log_msg = log_msg.format(full_name=self.full_name)
        self.logger.info(log_msg)

        while True:
            try:
                self.check_gunicorn()
                try:
                    sender, \
                    daemon_command, \
                    data = self.comm_handler.recv(timeout=GUNICORN_CHECK_INTERVAL)
                except TimeoutReached:
                    continue
                except ExitOnSignal:
                    break
                except Exception as e:
                    msg, log_msg = _("Error receiving daemon message: {error}", log=True)
                    msg = msg.format(error=e)
                    log_msg = log_msg.format(error=e)
                    self.logger.critical(log_msg, exc_info=True)
                    raise OTPmeException(msg) from e

                try:
                    self._handle_daemon_command(sender, daemon_command, data)
                except UnknownCommand as e:
                    log_msg = str(e)
                    self.logger.warning(log_msg)
                except DaemonQuit:
                    break
                except DaemonReload:
                    restart = self.configure()
                    if restart:
                        break
                    self.reload_cert()
                    self.comm_handler.send("controld", command="reload_done")
            except (KeyboardInterrupt, SystemExit):
                pass
            except Exception as e:
                log_msg = _("Unhandled error in restd: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
        self.shutdown()

# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import sys
import stat
import time
import copy
import gettext
import datetime
import threading
import importlib
import collections

if "OTPME_DEBUG_MODULE_LOADING" not in os.environ:
    os.environ['OTPME_DEBUG_MODULE_LOADING'] = "False"
if "OTPME_DEBUG_NEED_DECORATOR" not in os.environ:
    os.environ['OTPME_DEBUG_NEED_DECORATOR'] = "False"
if "OTPME_DEBUG_FILE_READ" not in os.environ:
    os.environ['OTPME_DEBUG_FILE_READ'] = "False"
if "OTPME_DEBUG_FILE_WRITE" not in os.environ:
    os.environ['OTPME_DEBUG_FILE_WRITE'] = "False"

if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
    print(f"Loading module: {__name__}")

import otpme
from otpme.lib import re
from otpme.lib.messages import message
from otpme.lib.encryption import get_module
from otpme.lib.messages import error_message

from otpme.lib.exceptions import *

# The translation functions get_translation() hands out, by language.
TRANSLATIONS = {}

# How many callers above the method that caught it raise_exception()
# shows under -dee.
RAISE_EXCEPTION_CALLERS = 5

# Read before the cache and index modules are imported, see load().
PREREAD_DIR_PARAMETERS = [
                    "DATA_DIR",
                    "SPOOL_DIR",
                    "CACHE_DIR",
                    "RUN_DIR",
                    "LOG_DIR",
                    ]

class OTPmeConfig(object):
    def __init__(self, tool_name="otpme", use_syslog=False,
        use_systemd_log=False, auto_load=True, quiet=False):
        # All registered methods.
        self.methods = []
        # All registered properties.
        self.properties = []
        # All registered extensions.
        self.extensions = []
        self.default_extensions = {}
        self.dn_attributes = {}
        self.default_acls = {}
        self.recursive_default_acls = {}
        # Method hooks to be handled by auth_on_action policy.
        self.auth_on_action_hooks = {}
        # Valid config parameter than can be added to objects
        # (register_config_parameter()).
        self.valid_config_params = {}
        self.default_policies = {}
        self.configfile_var_map = {}
        self.user_configfile_var_map = {}
        self.user_configfile_params = []
        self.merge_user_configfile_params = []
        self._post_register_methods = []
        # The value each config variable of the config file was registered
        # with, for a parameter that is taken out of the file (see load()).
        # Before config_var_types: from then on __setattr__() takes only
        # registered config variables.
        self.config_var_defaults = {}
        # Valid config variables and their type.
        self.config_var_types = {}
        # Processing mode.
        self.register_config_var("proc_mode", str, "multiprocessing")
        # Used in httpd/gunicron.
        self.register_config_var("thread_data", None, threading.local())
        # Users (instance) of the authenticated user.
        self.register_config_var("_auth_user", None, None)
        # Users token (instance) that was used to authenticate the user of the current
        # connection.
        self.register_config_var("_auth_token", None, None)
        # Whether we already looked whether the two above changed since
        # they were set. Once per request, see auth_object_checked().
        self.register_config_var("_auth_user_checked", bool, False)
        self.register_config_var("_auth_token_checked", bool, False)
        # Session UUID the user authenticated with. Set per request, so
        # it goes through thread local storage while we are threading,
        # see the auth_session property below.
        self.register_config_var("_auth_session", str, None)
        # The session_id of that session, for the audit log. Same storage
        # rules, see the auth_session_id property below.
        self.register_config_var("_auth_session_id", str, None)
        # Token to impersonate. Needs admin permissions.
        self.register_config_var("impersonate_token", None, None)
        # The token logged in while auth_token is the impersonated one.
        # A re-authentication asks for this one.
        self.register_config_var("org_auth_token", None, None)
        # Audit logger instance.
        self.register_config_var("audit_logger", None, None)
        # Main config file parameters.
        self.register_config_var("main_config", dict, None)
        # User config file path.
        self.register_config_var("user_conf_file", str, None)
        # Directory to store user specific signers (public keys).
        self.register_config_var("user_signers_dir", str, None)
        # Our pid.
        self.register_config_var("my_pid", int, None)
        # DB session to use.
        self.register_config_var("session", None, None)
        # Our host type.
        self.register_config_var("host_type", str, None)
        # Add objects in this order (e.g. on sync).
        self.register_config_var("_object_add_order", dict, {})
        # Receive objects in this order (e.g. on sync).
        self.register_config_var("_object_sync_order", dict, {})
        # Sync status stuff.
        self.register_config_var("SYNCING_STATUS_STRING", str, "SYNCING")
        self.register_config_var("SYNC_STATUS_LOCK_TYPE", str, "sync_status")
        # Node sync lock type.
        self.register_config_var("NODE_SYNC_LOCK_TYPE", str, "node_sync")
        # Data revision update lock type
        self.register_config_var("DATA_REVISION_LOCK_TYPE", str, "data_revision_update")
        # Set tool and log name.
        self.register_config_var("tool_name", str, tool_name)
        #self.register_config_var("log_name", str, "otpme")

        self.register_config_var("my_name", str, "OTPme")
        self.register_config_var("my_version", str, otpme.__version__)
        # Get python version.
        self.register_config_var("py_version", tuple, tuple(sys.version_info))
        # PAM log settings.
        self.register_config_var("pam_use_syslog", bool, False,
                            config_file_parameter="PAM_USE_SYSLOG")
        self.register_config_var("pam_use_systemd", bool, True,
                            config_file_parameter="PAM_USE_SYSTEMD")
        self.register_config_var("pam_use_logfile", bool, False,
                            config_file_parameter="PAM_USE_LOGFILE")
        self.register_config_var("pam_logfile", str, "/var/log/otpme/pam.log",
                            config_file_parameter="PAM_LOGFILE")
        # Audit log settings.
        self.register_config_var("audit_log_enabled", bool, False,
                            config_file_parameter="AUDIT_LOG_ENABLED")
        self.register_config_var("audit_log_facility", str, "DAEMON",
                            config_file_parameter="AUDIT_LOG_FACILITY")
        self.register_config_var("audit_log_server", str, None,
                            config_file_parameter="AUDIT_LOG_SERVER")
        self.register_config_var("audit_log_protocol", str, None,
                            config_file_parameter="AUDIT_LOG_PROTOCOL")
        self.register_config_var("audit_log_use_tls", bool, None,
                            config_file_parameter="AUDIT_LOG_USE_TLS")
        self.register_config_var("audit_log_ca_cert", str, None,
                            config_file_parameter="AUDIT_LOG_CA_CERT")
        self.register_config_var("audit_log_use_client_cert", bool, None,
                            config_file_parameter="AUDIT_LOG_USE_CLIENT_CERT")
        self.register_config_var("audit_log_cert", str, None,
                            config_file_parameter="AUDIT_LOG_CERT")
        self.register_config_var("audit_log_key", str, None,
                            config_file_parameter="AUDIT_LOG_KEY")
        # Syslog settings.
        self.register_config_var("syslog_enabled", bool, False,
                            config_file_parameter="SYSLOG_ENABLED")
        self.register_config_var("syslog_facility", str, "DAEMON",
                            config_file_parameter="SYSLOG_FACILITY")
        self.register_config_var("syslog_server", str, None,
                            config_file_parameter="SYSLOG_SERVER")
        self.register_config_var("syslog_protocol", str, None,
                            config_file_parameter="SYSLOG_PROTOCOL")
        self.register_config_var("syslog_use_tls", bool, None,
                            config_file_parameter="SYSLOG_USE_TLS")
        self.register_config_var("syslog_ca_cert", str, None,
                            config_file_parameter="SYSLOG_CA_CERT")
        self.register_config_var("syslog_use_client_cert", bool, None,
                            config_file_parameter="SYSLOG_USE_CLIENT_CERT")
        self.register_config_var("syslog_cert", str, None,
                            config_file_parameter="SYSLOG_CERT")
        self.register_config_var("syslog_key", str, None,
                            config_file_parameter="SYSLOG_KEY")
        # Default OTPme user/group.
        self.register_config_var("user", str, "otpme",
                            config_file_parameter="USER")
        self.register_config_var("group", str, "otpme",
                            config_file_parameter="GROUP")
        self.register_config_var("offline_methods", dict, {})
        # Hash type to derive offline token encryption key from password.
        self.register_config_var("offline_token_hash_type", str, "Argon2_i",
                                config_file_parameter="OFFLINE_TOKEN_HASH_TYPE",
                                user_config_file_parameter="OFFLINE_TOKEN_HASH_TYPE")
        # Failed offline logins/unlocks of a user before the offline
        # tokens are locked, and for how long (seconds).
        self.register_config_var("offline_max_fail", int, 5,
                                config_file_parameter="OFFLINE_MAX_FAIL")
        self.register_config_var("offline_fail_lock_time", int, 300,
                                config_file_parameter="OFFLINE_FAIL_LOCK_TIME")
        # Hash type to derive object export encryption key from password.
        self.register_config_var("object_export_hash_type", str, "Argon2_i",
                                config_file_parameter="OBJECT_EXPORT_HASH_TYPE",
                                user_config_file_parameter="OBJECT_EXPORT_HASH_TYPE")
        # Use pager?
        self.register_config_var("use_pager", [str,bool], "auto",
                                config_file_parameter="USE_PAGER",
                                user_config_file_parameter="USE_PAGER")
        # Default pinentry.
        self.register_config_var("pinentry", str, "/usr/bin/pinentry",
                                config_file_parameter="PINENTRY",
                                user_config_file_parameter="PINENTRY")
        self.register_config_var("_logger", None, None)
        # True while load() imports modules before it has read the config
        # file, see setup_logger().
        self.register_config_var("_before_config_file", bool, False)
        # The logger was built then, from the defaults.
        self.register_config_var("_logger_from_defaults", bool, False)
        # OTPme command that was called.
        self.register_config_var("command", None, None)
        # Index type to use.
        self.register_config_var("index_type", str, "postgres",
                                config_file_parameter="INDEX")
        self.register_config_var("cache_type", str, "redis",
                                config_file_parameter="CACHE")
        # Start/stop index DB on daemon start.
        self.register_config_var("autostart_index", bool, True,
                            config_file_parameter="AUTOSTART_INDEX")
        # Start/stop cache on daemon start.
        self.register_config_var("autostart_cache", bool, True,
                            config_file_parameter="AUTOSTART_CACHE")
        # Flush cache on daemon start.
        self.register_config_var("flush_cache_on_start", bool, True,
                            config_file_parameter="FLUSH_CACHE_ON_START")
        # Max posix message queue size.
        self.register_config_var("rlimit_msgqueue", int, 2621440000,
                            config_file_parameter="RLIMIT_MSGQUEUE")
        # Max open files. Raised here rather than left to the init
        # system: /etc/security/limits.conf is read by pam_limits, which
        # only runs for a PAM session (login, ssh, su) -- a daemon
        # started at boot never passes through it, and keeps the 1024
        # the kernel hands out. Setting it in the process itself works
        # whatever started us.
        #
        # controld runs as root, so the hard limit can go up too. Where
        # it cannot, the soft limit is still raised as far as the hard
        # one allows; see otpme/lib/__init__.py.
        self.register_config_var("rlimit_nofile", int, 65536,
                            config_file_parameter="RLIMIT_NOFILE")
        # Max posix message queue message size.
        self.register_config_var("_posix_msgsize_max", None, 8192,
                            config_file_parameter="POSIX_MSGSIZE_MAX")
        self.register_config_var("posix_msgsize_max", None, 8192)
        # Which daemons ask the kernel for a socket buffer of their own.
        # A daemon not named here is left to the kernel, which is what
        # almost all of them are.
        #
        # Asking at all is a decision and not a free improvement. The
        # kernel sizes a buffer itself and keeps adjusting it; setting
        # SO_RCVBUF switches that off, and the size then stands for as
        # long as the connection does. For a connection that carries a
        # keepalive, or a shell, that is memory held for nothing.
        #
        # What it buys is the size from the first byte. Left alone the
        # kernel starts a send buffer at the tcp_wmem default (16384 on
        # a stock Linux) and grows it over round trips, and a daemon
        # that makes many connections pays that ramp on each of them.
        #
        # The number asks for more than any kernel will give, on
        # purpose: setsockopt is capped at net.core.rmem_max without
        # saying so, so what is really being said is "as much as this
        # machine allows". The machine is where that is decided -- see
        # deploy/sysctl/99-otpme.conf -- and a node with the ceilings
        # raised gets more without anybody touching this.
        #
        # Measured on fsd, the FUSE client, with the ceilings raised far
        # enough to tell the sizes apart:
        #
        #     425984 per socket   slowest
        #    2097152              slower
        #    8388608              slower
        #   20971520              fastest
        #  209715200              no better than 20971520
        #
        # So it is worth it where data moves in bulk, and only there.
        self.register_config_var("daemon_socket_buffer", dict, {
                            # The FUSE client: many connections, and a
                            # share moves through them in 4 MiB chunks.
                            "fsd"       : 104857600,
                            # Backups, by the gigabyte.
                            "backupd"   : 104857600,
                            })
        # Which daemons have the kernel notice a client that is gone
        # without saying so: (idle, interval, count) in seconds, set as
        # TCP keepalive on the listening socket, which accepted
        # connections inherit it from.
        #
        # A connection waits for the next request without a timeout,
        # and a client that ends closes it, which recv() sees. One that
        # is gone without a word -- a reset, a power cut, a network that
        # is cut -- sends nothing, and nothing makes the server send
        # either. Its recv() then waits forever.
        #
        # backupd holds the lock on a repository for as long as the
        # connection lasts, so such a connection kept every further
        # backup of that object out: a node went a week without one.
        # With this it ends 60 + 4 * 15 seconds after the last word.
        # A backup the server is still working on is not cut short:
        # the kernel answers the probes for a client that is alive.
        self.register_config_var("daemon_tcp_keepalive", dict, {
                            "backupd"   : (60, 15, 4),
                            })
        # Which connections a client opens with its receive window kept
        # to this size, in bytes (TCP_WINDOW_CLAMP).
        #
        # Linux offers half the receive buffer as its window, and it
        # acknowledges at once only while the window it would offer next
        # is not smaller than the one it offered. With data in the
        # buffer that the program has not read yet, it is smaller, and
        # the ACK waits. The FUSE client of an encrypted share is such a
        # program: it decrypts a MiB while the next ones come in, so
        # every hundredth ACK came 1.7 ms late, and the node stood still
        # waiting for it -- a read went at 86 MB/s on a 1 GbE link,
        # while a plain share, read as it comes, went at 110. With the
        # window kept below what the buffer could offer, the window does
        # not get smaller and the ACK goes at once: 103-105 MB/s
        # (measured 2026-11-20, with a route that set it for one node).
        # 4 MiB is still far more than the link needs: at 0.25 ms round
        # trip a gigabit is about 30 KiB in flight.
        self.register_config_var("daemon_tcp_window_clamp", dict, {
                            "fsd"       : 4194304,
                            })
        # Global cap on a single incoming message frame (compressed
        # size), for a daemon that daemon_max_request_size does not
        # name. Also what a recv() reads at most in one go.
        #
        # This used to be called SOCKET_RECEIVE_BUFFER, beside a
        # SOCKET_SEND_BUFFER that nothing reads any more. Neither of
        # them ever was a socket buffer: that is set per daemon now and
        # bounded by the kernel, see daemon_socket_buffer above. The
        # old name said "make this large to speed up the fuse module",
        # which is not what this does -- it is how much a peer may send
        # in one frame, and raising it is a decision about what we
        # accept, not about speed.
        self.register_config_var("max_request_size", int, 104857600,
                            config_file_parameter="MAX_REQUEST_SIZE")
        # In-memory holder for the max size a request may reach AFTER
        # decompression (zip-bomb guard). This is what the decompress hot
        # path reads -- always present, in every process. Built-in default
        # 256 MB; each daemon overrides it at startup from the site config
        # parameter "max_decompressed_size" (registered in site.py).
        self.register_config_var("max_decompressed_size", int, 268435456)
        # Per-daemon cap on a single incoming request frame (compressed
        # size). Pre-auth-reachable daemons (authd, controld, idled) are
        # tightened hard; authenticated bulk-transfer daemons (backupd,
        # syncd, fsd, clusterd, mgmtd) stay generous. Daemons not listed
        # fall back to max_request_size.
        self.register_config_var("daemon_max_request_size", dict, {
                            # Pre-auth / control paths -- always small.
                            "authd"     : 1048576,      # 1 MB
                            "controld"  : 1048576,      # 1 MB
                            "idled"     : 1048576,      # 1 MB
                            # One command with a uuid and a role in it,
                            # and after that no OTPme request at all.
                            "racd"      : 1048576,      # 1 MB
                            "joind"     : 16777216,     # 16 MB (certs/keys)
                            "hostd"     : 16777216,     # 16 MB
                            "ldapd"     : 16777216,     # 16 MB
                            "ssod"      : 16777216,     # 16 MB (SAML/JWT)
                            "agent"     : 16777216,     # 16 MB
                            "scriptd"   : 33554432,     # 32 MB
                            "httpd"     : 33554432,     # 32 MB
                            # Authenticated bulk transfer -- keep generous.
                            "mgmtd"     : 104857600,    # 100 MB (restore/import)
                            "backupd"   : 104857600,    # 100 MB
                            "syncd"     : 104857600,    # 100 MB
                            "fsd"       : 104857600,    # 100 MB
                            "clusterd"  : 104857600,    # 100 MB
                            })
        # Connections the kernel finishes on its own and queues until a
        # worker accepts them. This is what carries a login storm while
        # every worker is busy -- a client whose connection waits in
        # there notices nothing but the delay. Kept well below the
        # kernels own limit (net.core.somaxconn) does not help anybody:
        # overflowing it drops the SYN on TCP (the client retries) and
        # refuses the connect right away on a unix socket, which is the
        # path ldapd, freeradius and the web portal take to authd.
        # Each daemon reads this from its own host object at startup
        # (inherited from unit/site) into config.socket_backlog, which
        # is what the listening sockets are built with. Processes
        # without a backend (the agent, command line tools) keep this
        # default.
        self.register_config_var("socket_backlog", int, 1024)
        # Per-daemon idle timeout: how long a connection may sit there
        # without asking anything before we close it. A worker serves one
        # connection at a time, so a client that connects, completes the
        # handshake and then says nothing holds a worker for good --
        # <authd_workers> of those and nobody authenticates anywhere in
        # the realm any more. Only counts the wait for the next request,
        # never the work on one, so a token that takes its time (e.g. a
        # push token waiting for the user) is not affected. 0 disables
        # it, which is where every daemon starts: it is set for the ones
        # we know what their connections look like. Daemons not listed
        # have no timeout.
        #
        # This reaps silent and dead connections. It is not a defence
        # against someone who means it: whatever we allow a real login
        # is available to an attacker for the price of one request, so
        # the value has to fit the slowest legitimate client, and the
        # occupancy problem has to be solved elsewhere.
        self.register_config_var("daemon_idle_timeout", dict, {
                            # A login waits here while the user is
                            # typing their password/OTP or looking for
                            # their smartcard, so this has to outlast a
                            # person at a prompt. 120s is what sshd
                            # gives a login (LoginGraceTime), and
                            # login(1) gives 60s (LOGIN_TIMEOUT), so
                            # nothing that comes through PAM can hold a
                            # connection longer than this anyway.
                            "authd"     : 120,
                            })
        # How long a process may use an object out of its instance cache
        # before it asks the index whether the object changed. Zero means
        # ask every time, which costs one index query per cache hit.
        # Not a config file parameter: it is set by whoever knows that
        # objects a few seconds behind are good enough for what it does.
        # authd does that below, and the commands that walk a tree say
        # so in their command map ('cache_update_interval', see
        # OTPmeJob.start_job()).
        self.register_config_var("cache_update_interval", int, 0)
        # Realm infos.
        self.register_config_var("realm", str, None)
        self.register_config_var("realm_uuid", str, None)
        # Site infos.
        self.register_config_var("site", str, None)
        self.register_config_var("site_uuid", str, None)
        self.register_config_var("site_auth_fqdn", str, None)
        self.register_config_var("site_mgmt_fqdn", str, None)
        self.register_config_var("site_sso_fqdn", str, None)
        self.register_config_var("site_address", str, None)

        # Users otpme config.
        self.register_config_var("user_config", dict, None)
        # Indicates config reload.
        self.register_config_var("config_reload", bool, None)
        self.register_config_var("user_config_reload", bool, None)

        self.register_config_var("handle_files_dirs", bool, True,
                                config_file_parameter="HANDLE_FILES_DIRS")
        self.register_config_var("last_config_file_checksum", str, None)
        self.register_config_var("last_user_config_file_checksum", str, None)

        self.register_config_var("log_filter", list, [])
        self.register_config_var("loglevel", str, "INFO",
                            config_file_parameter="LOGLEVEL")
        self.register_config_var("color_logs", bool, False)
        self.register_config_var("log_auth_data", [bool, list], False,
                                config_file_parameter="LOG_AUTH_DATA")
        self.register_config_var("log_exc_info", bool, False,
                                config_file_parameter="LOG_EXC_INFO")

        # Indicates an ongoing realm init.
        self.register_config_var("realm_init", bool, False)
        # Indicates an ongoing site init.
        self.register_config_var("site_init", bool, False)
        # Indicates an ongoing realm join.
        self.register_config_var("realm_join", bool, False)
        # Indicates if we should write objects to the backend.
        self.register_config_var("no_backend_writes", bool, False)
        # Write objects while our site is in maintenance (see
        # maintenance.override()).
        self.register_config_var("maintenance_override", bool, False)
        # Indicates caching is enabled.
        self.register_config_var("cache_enabled", bool, False)
        # Indicates if locking is enabled.
        self.register_config_var("locking_enabled", bool, True)
        # Indicates typing is enabled.
        self.register_config_var("typing_enabled", bool, False)
        # Job timeout.
        self.register_config_var("job_timeout", int, 60)
        # Active (committing) transactions prevent jobs from being stopped.
        self.register_config_var("active_transactions", list, [])

        self.register_config_var("command_handler", None, None)
        self.register_config_var("command_line_opts", list, [])

        self.register_config_var("print_raw_sign_data", bool, False)
        self.register_config_var("add_job_id_to_proctitle", bool, False,
                                config_file_parameter="SHOW_JOB_TITLE")

        self.register_config_var("disk_encryption", str, "FERNET")
        self.register_config_var("disk_encryption_mod", object, None)

        self.register_config_var("cli_object_type", str, "main")

        # Force operation (-f).
        self.register_config_var("force", bool, False)
        # Custom changelog entry text (--changelog).
        self.register_config_var("changelog", [None, str], None)
        # Indicates we run in daemon mode.
        self.register_config_var("daemon_mode", bool, False)
        # Daemon we are running at.
        self.register_config_var("daemon_name", str, None)
        # Global connect timeout (-t).
        self.register_config_var("connect_timeout", int, 5)
        # Global connection timeout (-tt).
        self.register_config_var("connection_timeout", int, 15)
        # Session reneg timeout (--reneg-timeout).
        self.register_config_var("reneg_timeout", int, 30)
        # Terminal size.
        self.register_config_var("term_size", dict, None)
        self.register_config_var("daemons", list, [])
        # Is this host a OTPme SSO server?
        self.register_config_var("sso_server", bool, False,
                                config_file_parameter="SSO_SERVER")
        # Is this host a OTPme backup server?
        self.register_config_var("backup_server", bool, False,
                                config_file_parameter="BACKUP_SERVER")
        self.register_config_var("allow_new_backup_repos", [list, bool], False,
                                config_file_parameter="ALLOW_NEW_BACKUP_REPOS")
        self.register_config_var("backup_repository", str, None,
                                config_file_parameter="BACKUP_REPOSITORY")
        self.register_config_var("backup_mode", str, "pack",
                                config_file_parameter="BACKUP_MODE")
        self.register_config_var("backup_key_file", str, "/etc/otpme/backup.key",
                                config_file_parameter="BACKUP_KEY_FILE")
        self.register_config_var("backup_repo_pass_file", str, "/etc/otpme/backup.pass",
                                config_file_parameter="BACKUP_REPO_PASS_FILE")
        self.register_config_var("backup_key", str, None)
        self.register_config_var("backup_repo_pass", str, None)
        self.register_config_var("backup_exclude_special", bool, True,
                                config_file_parameter="BACKUP_EXCLUDE_SPECIAL")
        self.register_config_var("backup_excludes", list, None,
                                config_file_parameter="BACKUP_EXCLUDES")
        self.register_config_var("backup_includes", list, None,
                                config_file_parameter="BACKUP_INCLUDES")
        # The certificate the backup server has to show, see
        # otpme-backup get_server_fp.
        self.register_config_var("backup_host_fp", str, None,
                                config_file_parameter="BACKUP_HOST_FP")
        self.register_config_var("backup_client_cert", str, None,
                                config_file_parameter="BACKUP_CLIENT_CERT")
        self.register_config_var("backup_client_key", str, None,
                                config_file_parameter="BACKUP_CLIENT_KEY")
        self.register_config_var("backup_client_ca", str, None,
                                config_file_parameter="BACKUP_CLIENT_CA")

        self.register_config_var("controld_heartbeat_interval", int, 15,
                                config_file_parameter="CONTROLD_HEARTBEAT_INTERVAL")
        self.register_config_var("controld_heartbeat_retry_interval", int, 3,
                            config_file_parameter="CONTROLD_HEARTBEAT_RETRY_INTERVAL")
        self.register_config_var("controld_heartbeat_timeout", int, 15,
                                config_file_parameter="CONTROLD_HEARTBEAT_TIMEOUT")
        self.register_config_var("controld_heartbeat_retry", int, 3,
                            config_file_parameter="CONTROLD_HEARTBEAT_RETRY")

        self.register_config_var("agent_connection_idle_timeout", int, 300,
                        config_file_parameter="AGENT_CONNECTION_IDLE_TIMEOUT")
        self.register_config_var("agent_keepalive_interval", int, 5,
                                config_file_parameter="AGENT_KEEPALIVE_INTERVAL")
        # How often otpme-agent fetches the passwords this host may keep
        # for offline use, besides at login and when idled says one of
        # them changed (see otpme.lib.pass_cache).
        self.register_config_var("agent_pass_cache_interval", int, 3600,
                                config_file_parameter="AGENT_PASS_CACHE_INTERVAL")
        # Whether otpme-agent asks the user to confirm each use of the
        # PIV card while it has a PIV session. Main config only.
        self.register_config_var("agent_confirm_actions", bool, True,
                                config_file_parameter="AGENT_CONFIRM_ACTIONS")

        # Use DNS to get the realm/site a host logs in to. The address of
        # a site always comes from its FQDNs, see connections.get().
        self.register_config_var("login_use_dns", bool, True,
                                config_file_parameter="LOGIN_USE_DNS")
        # Use direct API calls instead of connecting to the daemons.
        self.register_config_var("use_api", bool, False)
        # Emulate login token when running in API mode.
        self.register_config_var("api_auth_token", None, None)
        # Use a running ssh-agent for authentication with daemons.
        self.register_config_var("use_ssh_agent", None, "auto")
        # Use a connected smartcard for authentication with daemons.
        self.register_config_var("use_smartcard", None, "auto")
        # Read password from stdin.
        self.register_config_var("read_stdin_pass", bool, False)
        # Password read from stdin.
        self.register_config_var("stdin_pass", str, None)
        # How long a job waits for an object locked by another job
        # (--lock-wait-timeout). 0: do not wait.
        self.register_config_var("lock_wait_timeout", int, 0)
        # Use direct backend access (e.g. in daemon mode).
        self.register_config_var("use_backend", None, None)
        # Debug mode.
        self.register_config_var("debug_enabled", bool, False)
        self.register_config_var("debug_levels", dict, {})
        # The user name of the current process. We need this
        # to e.g. debug timings while users logs in when auth user
        # is not yet set.
        self.register_config_var("debug_user", str, None)
        # The users debugging is enabled for (e.g. show method timings).
        self.register_config_var("debug_users", list, [])
        # The daemons debugging is enabled for (e.g. show method timings).
        self.register_config_var("debug_daemons", list, [])
        # The sorting field for cProfile.
        self.register_config_var("debug_profile_sort", str, "tottime")
        self.register_config_var("debug_profile_callers", list, [])
        # The functions debug timing is enabled for.
        self.register_config_var("debug_func_names", list, [])
        # The function debug timing starts at.
        self.register_config_var("debug_func_start", list, [])
        # The function caches debugging is enabled for.
        self.register_config_var("debug_func_caches", list, [])
        # Start daemon in background.
        self.register_config_var("daemonize", bool, True)
        # Be verbose.
        self.register_config_var("verbose_level", int, 0)
        # Limit a function/method must at least take to be printed.
        self.register_config_var("debug_timing_limit", float, 0.2)
        # Print warning if function/method call took longer than debug timing limit.
        self.register_config_var("print_timing_warnings", bool, False)
        # Print result of function/method calls that took longer than debug timing limit.
        self.register_config_var("print_timing_results", bool, False)
        # Print each time a method gets slower.
        self.register_config_var("print_method_slowness", bool, False)
        # Print tracebacks.
        self.register_config_var("print_tracebacks", bool, None,
                                config_file_parameter="TRACEBACKS")
        # Keep floating IP address on daemon stop.
        self.register_config_var("keep_floating_ip", bool, False)
        # Enable logging via syslog.
        self.register_config_var("use_syslog", bool, use_syslog)
        # Enable logging via systemd-journald.
        self.register_config_var("use_systemd_log", bool, use_systemd_log)
        # Enable logging to file.
        self.register_config_var("file_logging", bool, False)
        # Override logfile path (-l).
        self.register_config_var("force_logfile", None, None)
        # Host UUID.
        self.register_config_var("uuid", str, None)
        ## OID locking is required with sqlite index.
        #self.register_config_var("oid_locking_enabled", bool, False)

        # Raise exceptions in debug mode.
        self.register_config_var("raise_exceptions", bool, False)

        # Master key we need to en-/decrypt sensitive config data.
        self.register_config_var("master_key", str, None)
        # Salt used when hashing passwords.
        self.register_config_var("password_hash_salt", str, None)
        # Cluster key used to secure cluster communication.
        self.register_config_var("cluster_key", str, None)
        # Do sync on master node failover.
        self.register_config_var("master_failover_sync", bool, False,
                            config_file_parameter="MASTER_FAILOVER_SYNC")
        # Wait for objects to be written to cluster nodes.
        self.register_config_var("wait_for_cluster_writes", bool, True)

        # Realm/site we connect to (-r/-s)
        self.register_config_var("connect_realm", str, None)
        self.register_config_var("connect_site", str, None)
        # Base CA paths.
        #self.register_config_var("realm_ca_path", str, None)
        #self.register_config_var("site_ca_path", str, None)
        # Which auth type the user authenticated (e.g. sotp). Set per
        # request, so it goes through thread local storage while we are
        # threading, see the auth_type property below.
        self.register_config_var("_auth_type", None, None)
        # Token with realm admin rights.
        self.register_config_var("admin_token_uuid", str, None)
        # OTPme site admin role UUID.
        self.register_config_var("admin_role_uuid", str, None)
        # OTPme realm users group UUID.
        self.register_config_var("realm_users_group_uuid", str, None)
        # Run root scripts as this user.
        self.register_config_var("root_script_user", str, "nobody",
                            config_file_parameter="ROOT_SCRIPT_USER")
        self.register_config_var("root_script_group", str, "nogroup",
                            config_file_parameter="ROOT_SCRIPT_GROUP")
        # Run push scripts as this user, None is the one above.
        self.register_config_var("push_script_user", str, None,
                            config_file_parameter="PUSH_SCRIPT_USER")
        self.register_config_var("push_script_group", str, None,
                            config_file_parameter="PUSH_SCRIPT_GROUP")
        # Share root.
        self.register_config_var("share_root", str, None,
                            config_file_parameter="SHARE_ROOT")

        # Policy ignore stuff.
        self.register_config_var("ignore_policy_types", list, [])
        self.register_config_var("ignore_policy_tags", list, [])
        # Backend policy stuff.
        self.register_config_var("backend_policy_interval", int, 60,
                            config_file_parameter="BACKEND_POLICY_INTERVAL")
        # hostd sync interval in seconds.
        self.register_config_var("hostd_sync_interval", int, 180,
                                config_file_parameter="SYNC_INTERVAL")
        # To prevent our local objects from beeing in an inconsistent state (e.g. token
        # is synced but not its second factor token) we need to be in an consistent
        # state with the master node at least at one point while doing a sync. The
        # hostd sync retry count paramter configures how many times we will try to get
        # a consistent state until the sync counts as failed and is retried after the
        # hostd sync retry interval.
        self.register_config_var("hostd_sync_retry_count", int, 5,
                                config_file_parameter="SYNC_RETRY_COUNT")
        # Retry interval if sync failed (e.g. network problems) in seconds.
        self.register_config_var("hostd_sync_retry_interval", int, 10,
                                config_file_parameter="SYNC_RETRY_INTERVAL")
        # Ignore if objects changed while syncing.
        self.register_config_var("hostd_sync_ignore_changed_objects", bool, False,
                            config_file_parameter="SYNC_IGNORE_CHANGED_OBJECTS")
        # Whether the public keys of other hosts are pinned here.
        #
        # A remote access session is held against the key the host was
        # joined with, read from this host's copy of the tree. With this
        # the copy is not the last word: the key of a host we have not
        # seen before is written down on the first sync that brings it,
        # and a key that differs from the one written down does not
        # replace it. Somebody with root says yes to that, by hand
        # (otpme-tool update_host_keys), and until then the key that was
        # written down is the one that counts.
        #
        # Off by default, because it means a step per host. On, it is
        # what known_hosts is for ssh: a key that changes because
        # somebody changed the tree is a key that stops a session.
        self.register_config_var("pin_host_keys", bool, False,
                            config_file_parameter="PIN_HOST_KEYS")
        # The same for the encrypt keys of users, which otpme-pass
        # encrypts for (user_key_pins.py).
        self.register_config_var("pin_user_keys", bool, False,
                            config_file_parameter="PIN_USER_KEYS")

        # Object types that are in tree.
        # The order of this list is important (e.g. for signature tags)
        self.register_config_var("tree_object_types", list, [])
        # Object types that are out of tree.
        self.register_config_var("flat_object_types", list, [])
        # All object types.
        self.register_config_var("object_types", list, [])
        # All sub object types (e.g. token types).
        self.register_config_var("sub_object_types", dict, {})
        # The version of the object config this code writes, by object
        # type and by (object type, sub type).
        self.register_config_var("object_versions", dict, {})
        self.register_config_var("sub_object_versions", dict, {})
        # Object is a backend object.
        self.register_config_var("backend_object_types", list, [])
        # Objects that can be uniquely identified by their name.
        self.register_config_var("name_uniq_objects", list, [])
        # Attributes to build backup filename.
        self.register_config_var("backup_attributes", dict, {})
        # LDAP object types.
        self.register_config_var("ldap_object_types", dict, {})

        # Objects we cache and their limit.
        self.register_config_var("cache_objects", dict, {})

        # Cache regions for function and dogpile caches.
        self.register_config_var("cache_regions", dict, {})

        # Will filled with valid attribute types for each extension/object.
        self.register_config_var("attribute_types", dict, {})

        # xxxxxxxx
        # FIXME: add config file parameter?
        # Some base dirs.
        self.register_config_var("tmp_dir", str, "/tmp")
        self.register_config_var("bin_dir", str, "/usr/local/bin",
                                config_file_parameter="BIN_DIR")

        self.register_config_var("data_dir", str, "/var/lib/otpme",
                                config_file_parameter="DATA_DIR")
        self.register_config_var("spool_dir", str, "/var/spool/otpme",
                                config_file_parameter="SPOOL_DIR")
        self.register_config_var("cache_dir", str, "/var/cache/otpme",
                                config_file_parameter="CACHE_DIR")
        self.register_config_var("run_dir", str, "/var/run/otpme",
                                config_file_parameter="RUN_DIR")
        self.register_config_var("log_dir", str, "/var/log/otpme",
                                config_file_parameter="LOG_DIR")
        self.register_config_var("mount_root_dir", str, "/otpme",
                                config_file_parameter="MOUNT_ROOT_DIR")
        self.register_config_var("backup_dir", str, "/var/backups",
                                config_file_parameter="BACKUP_DIR")

        # Set some default filenames.
        self.register_config_var("config_file_name", str, None)
        self.config_file_name = f"{self.my_name.lower()}.conf"
        self.register_config_var("uuid_file_name", str, None)
        self.uuid_file_name = f"{self.my_name.lower()}.uuid"
        self.register_config_var("host_type_file_name", str, None)
        self.host_type_file_name = f"{self.my_name.lower()}.host_type"
        self.register_config_var("master_pass_salt_file_name", str, None)
        self.master_pass_salt_file_name = f"{self.my_name.lower()}.key_salt"
        self.register_config_var("password_hash_salt_file_name", str, None)
        self.password_hash_salt_file_name = f"{self.my_name.lower()}.pass_salt"
        self.register_config_var("auth_cache_key_file_name", str, None)
        self.auth_cache_key_file_name = f"{self.my_name.lower()}.auth_cache_key"
        self.register_config_var("db_pass_file_name", str, None)
        self.db_pass_file_name = f"{self.my_name.lower()}.db_pass"

        # Set some default file paths.
        self.register_config_var("config_dir", str, None)
        self.config_dir = os.path.join("/etc", self.my_name.lower())
        self.register_config_var("config_file", str, None)
        self.config_file = os.path.join(self.config_dir, self.config_file_name)
        self.register_config_var("uuid_file", str, None)
        self.uuid_file = os.path.join(self.config_dir, self.uuid_file_name)
        # Whether we are a host or a node, next to our UUID. Out of our
        # own object it is known only to whoever may read the tree, and a
        # user may not (see host.load_data()).
        self.register_config_var("host_type_file", str, None)
        self.host_type_file = os.path.join(self.config_dir, self.host_type_file_name)
        self.register_config_var("master_pass_salt_file", str, None)
        self.master_pass_salt_file = os.path.join(self.config_dir, self.master_pass_salt_file_name)
        self.register_config_var("password_hash_salt_file", str, None)
        self.password_hash_salt_file = os.path.join(self.config_dir, self.password_hash_salt_file_name)
        # Node-local HMAC key that protects the otpme-auth-cache entries
        # in Redis/Memcached. Lazily created on first use (see
        # get_auth_cache_key()). Mode 0o600 / otpme:otpme -- same access
        # bracket as the Redis socket (SOCKET_PERMS=700).
        self.register_config_var("auth_cache_key_file", str, None)
        self.auth_cache_key_file = os.path.join(self.config_dir, self.auth_cache_key_file_name)
        # Cached HMAC key bytes for the lifetime of the process.
        self.register_config_var("_auth_cache_key", bytes, None)
        # MySQL DB password file for the otpme DB user. Lazily created
        # on first use (see get_db_pass()). Mode 0o640 / otpme:otpme --
        # the otpme group is the same access bracket as the MySQL Unix
        # socket itself (0o770), and fsd may run as another OS user
        # that is a member of the otpme group to talk to the DB. Before
        # this file existed, the DB password was hardcoded to
        # `config.user` ("otpme"), which is what get_db_pass() falls
        # back to so existing installs keep working without explicit
        # migration code.
        self.register_config_var("db_pass_file", str, None)
        self.db_pass_file = os.path.join(self.config_dir, self.db_pass_file_name)
        self.register_config_var("_db_pass", str, None)
        self.register_config_var("signers_dir", str, None)
        self.signers_dir = os.path.join(self.config_dir, "signers")

        self.register_config_var("otpme_lib_dir", str, None)
        self.otpme_lib_dir = str(os.path.dirname(__file__))
        self.register_config_var("base_dir", str, None)
        self.base_dir = os.path.dirname(self.otpme_lib_dir)
        self.register_config_var("locale_dir", str, None)
        self.register_config_var("supported_languages", list, ["en"])
        self.register_config_var("language", str, 'env',
                                config_file_parameter="LANGUAGE",
                                user_config_file_parameter="LANGUAGE")
        self.register_config_var("log_language", str, 'en',
                                config_file_parameter="LOG_LANGUAGE")
        self.locale_dir = os.path.join(self.base_dir, "locale")
        self.register_config_var("extensions_dir", str, None)
        self.extensions_dir = os.path.join(self.otpme_lib_dir, "extensions")
        self.register_config_var("token_dir", str, None)
        self.token_dir = os.path.join(self.otpme_lib_dir, "token")
        #self.register_config_var("smartcard_dir", str, None)
        #self.smartcard_dir = os.path.join(self.otpme_lib_dir, "smartcard")
        self.register_config_var("script_dir", str, None)
        self.script_dir = os.path.join(self.config_dir, "scripts")
        self.register_config_var("policy_dir", str, None)
        self.policy_dir = os.path.join(self.otpme_lib_dir, "policy")
        self.register_config_var("resolver_dir", str, None)
        self.resolver_dir = os.path.join(self.otpme_lib_dir, "resolver")
        self.register_config_var("dictionary_dir", str, None)
        self.dictionary_dir = os.path.join(self.config_dir, "dicts")
        self.register_config_var("schema_dir", str, None)
        self.schema_dir = os.path.join(self.config_dir, "schema")

        # Some dirs are set after reading the config (their parent dir).
        self.register_config_var("locks_dir", str, None)
        self.register_config_var("pidfile_dir", str, None)
        self.register_config_var("sockets_dir", str, None)
        self.register_config_var("sync_dir", str, None)
        self.register_config_var("audit_log_spool_dir", str, None)
        self.register_config_var("node_sync_file", str, None)
        self.register_config_var("node_sync_time_file", str, None)
        self.register_config_var("node_joined_file", str, None)
        self.register_config_var("realm_data_file_path", str, None)
        self.register_config_var("sync_status_file_path", str, None)
        self.register_config_var("offline_dir", str, None)
        self.register_config_var("offline_token_dir", str, None)
        self.register_config_var("env_dir", str, None)
        self.register_config_var("nsscache_dir", str, None)
        self.register_config_var("sign_key_cache_dir", str, None)
        self.register_config_var("host_key_pin_dir", str, None)
        self.register_config_var("user_key_pin_dir", str, None)
        self.register_config_var("ssh_deploy_dir", str, None)
        self.register_config_var("authorized_keys_dir", str, None)
        self.register_config_var("nsscache_spool_dir", str, None)
        self.register_config_var("nsscache_objects_dir", str, None)
        self.register_config_var("transaction_dir", str, None)

        ssl_dir = os.path.join(self.config_dir, "ssl")
        self.register_config_var("ssl_dir", str, ssl_dir)
        ssl_key_file = os.path.join(self.ssl_dir, "key.pem")
        self.register_config_var("ssl_key_file", str, ssl_key_file,
                                config_file_parameter="SSL_KEY_FILE")
        ssl_cert_file = os.path.join(self.ssl_dir, "cert.pem")
        self.register_config_var("ssl_cert_file", str, ssl_cert_file,
                                config_file_parameter="SSL_CERT_FILE")
        ssl_ca_file = os.path.join(self.ssl_dir, "ca.pem")
        self.register_config_var("ssl_ca_file", str, ssl_ca_file,
                                config_file_parameter="SSL_CA_FILE")
        ssl_site_cert_file = os.path.join(self.ssl_dir, "{realm}-{site}.pem")
        self.register_config_var("ssl_site_cert_file", str, ssl_site_cert_file,
                                config_file_parameter="SSL_SITE_CERT_FILE")
        host_key_file = os.path.join(self.ssl_dir, "hostkey.pem")
        self.register_config_var("host_key_file", str, host_key_file,
                                config_file_parameter="HOST_KEY_FILE")

        self.register_config_var("nsscache_sync_file", str, None)

        self.register_config_var("nsscache_pidfile", str, None)

        self.register_config_var("use_mgmtd_socket", bool, False,
                                config_file_parameter="USE_MGMTD_SOCKET",
                                user_config_file_parameter="USE_MGMTD_SOCKET")
        self.register_config_var("use_socket", bool, False)
        # Whether this request authenticated over our local socket. Set
        # per request, so it goes through thread local storage while we
        # are threading, see the socket_auth property below.
        self.register_config_var("_socket_auth", bool, False)

        self.register_config_var("floating_ip_iface", str, None,
                                config_file_parameter="FLOATING_IP_IFACE")

        self.register_config_var("controld_pidfile", str, None)
        self.register_config_var("authd_socket_path", str, None)
        self.register_config_var("ssod_socket_path", str, None)
        self.register_config_var("mgmtd_socket_path", str, None)
        self.register_config_var("hostd_socket_path", str, None)
        self.register_config_var("clusterd_socket_path", str, None)
        self.register_config_var("key_command", str, None,
                                config_file_parameter="KEY_COMMAND")
        self.register_config_var("master_key_hash_type", str, "Argon2_i",
                                config_file_parameter="MASTER_KEY_HASH_TYPE")
        # Compress object JSON files.
        self.register_config_var("object_json_compression", str, None,
                                config_file_parameter="OBJECT_JSON_COMPRESSION")
        # Prettify object JSON.
        self.register_config_var("prettify_object_json", bool, False,
                                config_file_parameter="PRETTIFY_OBJECT_JSON")
        # fsync every file filetools.create_file() writes, and its
        # directory. Off by default: a file is replaced by rename either
        # way, which ext4 keeps whole across a crash without it, and an
        # fsync costs milliseconds on every file of every write. For a
        # filesystem that does not, or where the last seconds before a
        # crash must not be lost.
        self.register_config_var("fsync_file_writes", bool, False,
                                config_file_parameter="FSYNC_FILE_WRITES")

        # FIXME: where to configure this?
        # Index journal settings.
        self.register_config_var("index_journal_max", int, 128)

        # All base objects.
        self.register_config_var("base_objects", dict, {})
        # Default units of objects.
        self.register_config_var("default_units", dict, {})
        # All internal objects.
        self.register_config_var("internal_objects", dict, {})
        # All supported smartcard types.
        self.register_config_var("supported_smartcards", dict, {})
        # All token types that support ssh auth.
        self.register_config_var("ssh_token_types", list, [])
        # Timeout for second node to appear in two node clusters.
        self.register_config_var("two_node_timeout", int, 30,
                            config_file_parameter="TWO_NODE_TIMEOUT")

        self.register_config_var("per_site_objects", dict, {})
        self.register_config_var("object_templates", dict, {})

        self.register_config_var("force_token_signers", [None, list], None,
                                config_file_parameter="FORCE_TOKEN_SIGNERS")
        self.register_config_var("force_key_script_signers", [None, list], None,
                            config_file_parameter="FORCE_KEY_SCRIPT_SIGNERS")
        self.register_config_var("force_agent_script_signers", [None, list], None,
                            config_file_parameter="FORCE_AGENT_SCRIPT_SIGNERS")

        # Signer types a normal user is allowed to add. This applies
        # to any signature type that is checked on the client computer.
        valid_private_signer_types = [
                                    'token',
                                    'key_script',
                                    'agent_script',
                                    ]
        self.register_config_var("valid_private_signer_types", list, valid_private_signer_types)

        self.register_config_var("fetch_scripts", bool, False)

        self.register_config_var("_login_user", str, None)

        self.register_config_var("deny_login_users", [None, list], None,
                                config_file_parameter="DENY_LOGIN_USERS")
        self.register_config_var("valid_login_users", [None, list], None,
                                config_file_parameter="VALID_LOGIN_USERS")

        self.register_config_var("allow_dynamic_groups", [None, list], None,
                                config_file_parameter="ALLOW_DYNAMIC_GROUPS")
        self.register_config_var("deny_dynamic_groups", [None, list], None,
                                config_file_parameter="DENY_DYNAMIC_GROUPS")

        self.register_config_var("object_caches", [None, list], None,
                                config_file_parameter="OBJECT_CACHES")

        default_ports = {
                    'authd'     : '2020',
                    'hostd'     : '2021',
                    'mgmtd'     : '2022',
                    'syncd'     : '2023',
                    'joind'     : '2024',
                    'clusterd'  : '2025',
                    'ldapd'     : '2026',
                    'fsd'       : '2027',
                    'backupd'   : '2028',
                    'ssod'      : '2029',
                    'idled'     : '2030',
                    'racd'      : '2031',
                    }
        self.register_config_var("default_ports", dict, default_ports)

        default_listen_ports = {
                    'authd'     : '2020',
                    'hostd'     : '2021',
                    'mgmtd'     : '2022',
                    'syncd'     : '2023',
                    'joind'     : '2024',
                    'clusterd'  : '2025',
                    'ldapd'     : '2026',
                    'fsd'       : '2027',
                    'backupd'   : '2028',
                    'ssod'      : '2029',
                    'idled'     : '2030',
                    'racd'      : '2031',
                    }
        self.register_config_var("default_listen_ports", dict, default_listen_ports)

        self.register_config_var("listen_sockets", dict, {})

        # OTPme base attributes that are directly assigned to the IndexObject().
        otpme_base_attributes = [
                                'full_oid',
                                'read_oid',
                                'oid',
                                'uuid',
                                'realm',
                                'site',
                                'name',
                                'path',
                                'rel_path',
                                'checksum',
                                'sync_checksum',
                                'template',
                                'ldif',
                                'object_type',
                                'last_used',
                                #'acl',
                                #'enabled',
                                #'resolver',
                                #'resolver_key',
                                #'resolver_checksum',
                                #'create_time',
                                #'last_modified',
                                ]
        self.register_config_var("otpme_base_attributes", list, otpme_base_attributes)
        # Additional OTPme attributes.
        self.register_config_var("otpme_index_attributes", list, [])
        # LDAP attributes that should be added to the (file backend) attribute index.
        self.register_config_var("ldap_index_attributes", list, [])
        # All index attributes.
        self.register_config_var("index_attributes", list, [])
        # Which views of an object each index attribute goes to, by the
        # names OTPmeObject.get_sync_audiences() uses. An attribute that
        # names none of them travels to every view, which is what the
        # index did before there were views.
        self.register_config_var("index_attribute_sync", dict, {})
        # The same, for an object type that says something of its own
        # about an attribute other object types share with it:
        # {object_type: {attribute: views}}.
        self.register_config_var("index_attribute_sync_by_type", dict, {})
        # The attributes whose answer was registered for every object
        # type at once, with object_types="all". Kept apart from the
        # ones that simply have no answer yet, so add_index() can tell
        # a decision from an omission.
        self.register_config_var("index_attribute_all_types", list, [])

        self.register_config_var("node_jotp_len", int, 8)
        self.register_config_var("host_jotp_len", int, 8)
        self.register_config_var("join_jotp_hash_type", str, "PBKDF2")
        self.register_config_var("join_lotp_hash_type", str, "PBKDF2")

        self.register_config_var("object_config_file_name", str, "object.json")

        self.register_config_var("agent_vars_filename", str, ".ssh_agent_vars")

        valid_token_login_interfaces = [
                                        'gui',
                                        'tty',
                                        'ssh',
                                    ]
        self.register_config_var("valid_token_login_interfaces",
                                list, valid_token_login_interfaces)

        self.register_config_var("supported_protocols", dict, {})
        self.register_config_var("supported_encryption_types", dict, {})
        self.register_config_var("supported_encoding_types", dict, {})
        self.register_config_var("supported_compression_types", dict, {})
        # Compressions for whole files (e.g. OBJECT_JSON_COMPRESSION). Not
        # the ones above: those are headers of values in an object config,
        # and every name there is looked for as one.
        self.register_config_var("supported_file_compression_types", dict, {})
        self.register_config_var("supported_hash_types", dict, {})
        self.register_config_var("supported_ecdh_curves", dict, {})
        self.register_config_var("supported_ec_signing_curves", dict, {})

        self.register_config_var("sync_object_types", dict, {})
        self.register_config_var("cluster_object_types", list, [])

        self.register_config_var("use_radius_mod", bool, True,
                            config_file_parameter="USE_RADIUS_MOD")

        self.register_config_var("radius_start_servers", int, 32,
                            config_file_parameter="RADIUS_START_SERVERS")
        self.register_config_var("radius_max_servers", int, 64,
                            config_file_parameter="RADIUS_MAX_SERVERS")
        self.register_config_var("radius_min_spare_servers", int, 8,
                            config_file_parameter="RADIUS_MIN_SPARE_SERVERS")
        self.register_config_var("radius_max_spare_servers", int, 16,
                            config_file_parameter="RADIUS_MAX_SPARE_SERVERS")

        self.register_config_var("radius_mod_logfile", str, "/var/log/freeradius/radius-module.log",
                            config_file_parameter="RADIUS_MOD_LOGFILE")
        # Spread LDAP requests over the member nodes. Off by default:
        # it needs haproxy installed, and a single node works without
        # it. See otpme/lib/haproxy/utils.py.
        self.register_config_var("start_haproxy", bool, False,
                            config_file_parameter="START_HAPROXY")
        self.register_config_var("haproxy_bin", str, "/usr/sbin/haproxy",
                            config_file_parameter="HAPROXY_BIN")
        # The port clients reach LDAP on. 636 is where they look for
        # LDAPS, which is what dovecot and SOGo want to be pointed at.
        self.register_config_var("haproxy_port", int, 636,
                            config_file_parameter="HAPROXY_PORT")
        self.register_config_var("haproxy_maxconn", int, 4096,
                            config_file_parameter="HAPROXY_MAXCONN")
        self.register_config_var("haproxy_check_interval", str, "5s",
                            config_file_parameter="HAPROXY_CHECK_INTERVAL")
        self.register_config_var("haproxy_connect_timeout", str, "5s",
                            config_file_parameter="HAPROXY_CONNECT_TIMEOUT")
        # Generous: dovecot keeps its LDAP connection open between
        # logins, and cutting an idle one only makes it reconnect.
        self.register_config_var("haproxy_client_timeout", str, "1h",
                            config_file_parameter="HAPROXY_CLIENT_TIMEOUT")
        self.register_config_var("haproxy_server_timeout", str, "1h",
                            config_file_parameter="HAPROXY_SERVER_TIMEOUT")

        self.register_config_var("start_freeradius", bool, True,
                            config_file_parameter="START_FREERADIUS")
        self.register_config_var("freeradius_bin", str, "/usr/sbin/freeradius",
                            config_file_parameter="FREERADIUS_BIN")
        # With the Python module FreeRADIUS runs as this user, and the
        # module gets what it needs to know through hostd. Without it
        # otpme-auth reads the auth cache, and that takes the OTPme user.
        self.register_config_var("freeradius_user", str, "freerad",
                            config_file_parameter="FREERADIUS_USER")
        self.register_config_var("freeradius_group", str, "freerad",
                            config_file_parameter="FREERADIUS_GROUP")
        self.register_config_var("freeradius_log_dir", str, "/var/log/freeradius",
                            config_file_parameter="FREERADIUS_LOG_DIR")
        self.register_config_var("timezone", str, "Europe/Berlin",
                                config_file_parameter="TIMEZONE")
        # Debug stuff.
        self.register_config_var("debug_test", bool, False)

        # Set config to be imported via "from otpme.lib import config"
        otpme.lib.config = self

        # Load config etc.
        if auto_load:
            self.load(quiet=quiet)

    def __setattr__(self, name, value):
        """ Handle config variables and type checks. """
        if name == "methods":
            return object.__setattr__(self, name, value)
        if name == "properties":
            return object.__setattr__(self, name, value)
        if name in self.methods:
            return object.__setattr__(self, name, value)
        if name in self.properties:
            return object.__setattr__(self, name, value)
        if hasattr(OTPmeConfig, name):
            return object.__setattr__(self, name, value)
        if hasattr(self, "config_var_types") and value is not None:
            try:
                var_types = self.config_var_types[name]
            except Exception:
                msg = f"Unknown config variable: {name}"
                raise OTPmeException(msg) from None
            valid_value = False
            for var_type in var_types:
                if var_type is None:
                    valid_value = True
                    break
                if not isinstance(value, var_type):
                    continue
                valid_value = True
                break
            if valid_value is False:
                msg = f"Invalid value type for <{name}>: Need <{var_types}>: Got <{type(value)}>"
                raise OTPmeException(msg)
        self.__dict__[name] = value

    def process_config_file_param(self, name, val):
        """ Process config file paraemter. """
        # Get valid value types.
        try:
            val_types = self.config_var_types[name]
        except Exception:
            msg = _("Unknown config file parameter: {name}")
            msg = msg.format(name=name)
            raise OTPmeException(msg) from None
        if list in val_types:
            if isinstance(val, str):
                if "," in val:
                    # Replace spaces before/after comma.
                    val = val.replace(" ","").split(",")
                else:
                    # Make string a list.
                    val = [val]
        return val

    @property
    def users_group(self):
        return self.site

    @property
    def log_name(self):
        # Set name for logging.
        if self.tool_name == "otpme-controld" or self.tool_name == "otpme-agent":
            if self.tool_name == "otpme-agent":
                log_name = f"{self.tool_name}-{self.system_user()}"
            elif self.tool_name == "otpme-controld":
                if self.daemon_name:
                    log_name = self.daemon_name
                    log_name = f"{self.my_name.lower()}-{self.daemon_name}"
                else:
                    log_name = self.tool_name
        else:
            log_name = self.tool_name
        return log_name

    @property
    def log_file(self):
        if self.force_logfile:
            log_file = str(os.path.realpath(str(self.force_logfile)))
        else:
            if self.tool_name == "otpme-controld":
                log_file = os.path.join(self.log_dir, f"{self.log_name.lower()}.log")
            else:
                log_file = "/dev/null"
        return log_file

    @property
    def object_add_order(self):
        """ Return objects in add order. """
        from otpme.lib import stuff
        order_data = dict(self._object_add_order)
        add_order = stuff.order_data_by_deps(order_data)
        return add_order

    @property
    def object_sync_order(self):
        """ Return objects in sync order. """
        from otpme.lib import stuff
        order_data = dict(self._object_sync_order)
        sync_order = stuff.order_data_by_deps(order_data)
        return sync_order

    def reload(self, quiet=False, configure_logger=False):
        """ Reload config. """
        self.config_reload = True
        # Check if user config exists (e.g. this is a config reload).
        if self.user_config:
            self.user_config_reload = True
        # Reload config.
        self.load(quiet=quiet, configure_logger=configure_logger)

    def setup_locale(self, language, log_language=None):
        if log_language is None:
            log_language = self.log_language
        # Init gettext.
        gettext.bindtextdomain('otpme', self.locale_dir)
        gettext.textdomain('otpme')
        t = gettext.translation('otpme',
                            self.locale_dir,
                            languages=[language],
                            fallback=True)
        #t.install()

        # Init gettext for log messages.
        gettext.bindtextdomain('otpme', self.locale_dir)
        t_log = gettext.translation('otpme',
                                self.locale_dir,
                                languages=[log_language],
                                fallback=True)

        def get_locales(s, log=False):
            u = t.gettext(s)
            if not log:
                return u
            l = t_log.gettext(s)
            return u, l

        import builtins
        builtins._ = get_locales

    def get_translation(self, language):
        """ A translation function for the given language.

        _() translates into the language of the running process, which
        is the wrong one whenever we write to a user rather than to the
        log -- the recovery mail, for one. Mark those strings with a
        keyword of their own (see update_locale.sh) and translate them
        through this:

            _l = config.get_translation(user_language)
            subject = _l("Account recovery")
        """
        try:
            return TRANSLATIONS[language]
        except KeyError:
            pass
        translation = gettext.translation('otpme',
                                        self.locale_dir,
                                        languages=[language],
                                        fallback=True)
        TRANSLATIONS[language] = translation.gettext
        return translation.gettext

    def load(self, command=None, quiet=False, configure_logger=None):
        """ Load config. """
        from otpme.lib import stuff
        from otpme.lib import filetools
        from otpme.lib.register import register_module
        # Set own PID.
        self.my_pid = os.getpid()
        # Set command.
        self.command = command

        # Setup locale.
        self.setup_locale("en")

        # Get command line options.
        if not self.config_reload:
            from otpme.lib.help import get_main_opts
            try:
                main_opts = get_main_opts()
            except OTPmeException:
                # A bad command line option. There is no help screen to
                # print from in here, and whoever called us asks for the
                # options again right after and does have one -- it gets
                # the same error. Carry on with the defaults until then.
                main_opts = {}
            for var in main_opts:
                self.command_line_opts.append(var)
                val = main_opts[var]
                setattr(self, var, main_opts[var])

        # The cache and index modules registered next build their paths
        # from these when they are imported (INDEX_DIR, the log files of
        # postgres and redis, ...), which is before the config file is
        # read below. So the directories are taken from the file first;
        # without that DATA_DIR moved the objects but not the index.
        # Only on the first load: the modules are imported once, so a
        # changed directory takes a restart anyway.
        if not self.config_reload:
            self.preread_dirs()

        # The modules below take config.logger when they are imported
        # (logger = config.logger), so the logger is built from the
        # defaults here. It is built again once the file is read.
        if not self.config_reload:
            self._before_config_file = True

        # Register required modules.
        register_module("otpme.lib.filetools")
        # The file compressions filetools writes objects with, before
        # verify() checks OBJECT_JSON_COMPRESSION against them.
        register_module("otpme.lib.compression.base")
        # Register cache module before index because of dogpile dependency.
        register_module('otpme.lib.cache', ignore_deps=True)
        # Register index module after debug level was set by main opts but
        # before reading config file (index modules register config file parameters).
        register_module('otpme.lib.index', ignore_deps=True)

        # FIXME: what to do if UUID file is missing?
        # Get our UUID from file if it exists.
        if os.path.exists(self.uuid_file):
            fd = open(self.uuid_file, "r")
            self.uuid = fd.read().replace("\n", "")
            fd.close()

        # Set variables from command line options.
        # Try to read main config file.
        self.main_config = self.read(quiet=quiet)

        # Merge user config parameters.
        merged_config = dict(self.main_config)
        if self.use_user_config():
            # Set users signers dir.
            self.user_signers_dir = self.get_user_signers_dir(self.system_user())
            # Get user config.
            self.user_conf_file = self.get_user_conf_file(self.system_user())
            self.user_config = self.read_user_conf_file(self.user_conf_file,
                                                        quiet=quiet)
            for parameter in self.user_config:
                if parameter not in self.merge_user_configfile_params:
                    continue
                val = self.user_config[parameter]
                merged_config[parameter] = val

        # Before TRACEBACKS is looked at, which is only read while it is
        # unset.
        if self.config_reload:
            self.reset_removed_parameters(merged_config)

        # Try to read index type from config.
        try:
            self.index_type = merged_config['INDEX']
        except Exception:
            error_message(_("Error reading index parameter from config file."))
            exit(1)

        # If tracebacks are not enabled by command line option try to read config
        # setting.
        if self.print_tracebacks is None:
            # Try to read traceback setting from config.
            try:
                self.print_tracebacks = merged_config['TRACEBACKS']
            except Exception:
                # Not set: no tracebacks, as otpme.conf.dist has it. The
                # debug options turn them on (see help/__init__.py).
                self.print_tracebacks = False

        # Check if we should print out tracebacks.
        if not self.print_tracebacks:
            sys.tracebacklimit = 0

        # Map config file values to variables.
        for parameter in merged_config:
            if not parameter in self.configfile_var_map:
                msg = _("Unknown config file parameter: {config_file}: {parameter}")
                msg = msg.format(config_file=self.config_file, parameter=parameter)
                error_message(msg)
                continue
            var = self.configfile_var_map[parameter]
            val = merged_config[parameter]
            # Ignore empty values.
            if len(str(val)) == 0:
                continue
            # Do not override command line options.
            if var in self.command_line_opts:
                continue
            # Make sure we got a valid value from config file.
            if val is not None:
                val = self.process_config_file_param(var, val)
            try:
                setattr(self, var, val)
            except Exception as e:
                msg = _("Unable to set config parameter: {parameter}: {e}")
                msg = msg.format(parameter=parameter, e=e)
                error_message(msg)
        self._before_config_file = False

        if self.system_user() == "root":
            # Read backup repo pass file.
            if os.path.exists(self.backup_repo_pass_file):
                is_world_readable = bool(os.stat(self.backup_repo_pass_file).st_mode & stat.S_IROTH)
                if is_world_readable:
                    msg = _("Backup repo pass file is world readable: {file}")
                    msg = msg.format(file=self.backup_repo_pass_file)
                    print(msg)
                else:
                    try:
                        fd = open(self.backup_repo_pass_file, "r")
                        self.backup_repo_pass = fd.read().split("\n")[0].rstrip('\n')
                        fd.close()
                    except Exception as e:
                        msg = _("Failed to read backup repo pass file: {e}")
                        msg = msg.format(e=e)
                        raise OTPmeException(msg)

            # Read backup key file.
            if os.path.exists(self.backup_key_file):
                is_world_readable = bool(os.stat(self.backup_key_file).st_mode & stat.S_IROTH)
                if is_world_readable:
                    msg = _("Backup key file is world readable: {file}")
                    msg = msg.format(file=self.backup_key_file)
                    print(msg)
                else:
                    try:
                        fd = open(self.backup_key_file, "r")
                        self.backup_key = fd.read().split("\n")[0].rstrip('\n')
                        fd.close()
                    except Exception as e:
                        msg = _("Failed to read backup key file: {e}")
                        msg = msg.format(e=e)
                        raise OTPmeException(msg)

        # Setup locale.
        self.supported_languages += os.listdir(self.locale_dir)
        if self.language == "env":
            self.language = stuff.get_console_lang()
        if self.language not in self.supported_languages:
            msg = "Unsupported language: {lang}: Falling back to: en"
            msg = msg.format(lang=self.language)
            print(msg)
            self.language = "en"
        self.setup_locale(self.language)

        # Set realm/site stuff.
        if self.use_api:
            if self.connect_realm:
                self.realm = self.connect_realm
            else:
                self.connect_realm = self.realm
            if self.connect_site:
                self.site = self.connect_site
            else:
                self.connect_site = self.site
        else:
            if not self.connect_realm:
                self.connect_realm = self.realm
            if not self.connect_site:
                self.connect_site = self.site

        # Set some default values AFTER config file values are read above!
        self.pidfile_dir = os.path.join(self.run_dir, "pidfiles")
        self.sockets_dir = os.path.join(self.run_dir, "sockets")
        # Make sure we have a lock dir.
        self.locks_dir = os.path.join(self.run_dir, "locks")
        if self.daemon_mode and self.daemon_name == "agent":
            self.locks_dir = self.get_user_locks_dir(self.system_user())
        if self.system_user() != self.user:
            if self.system_user() != "root":
                self.locks_dir = self.get_user_locks_dir(self.system_user())
        filetools.create_dir(self.locks_dir)

        self.sync_dir = os.path.join(self.spool_dir, "sync")
        # Where the public keys of other hosts are pinned, and where a
        # key that wants to replace one waits for somebody to say yes.
        # In the spool and not in the cache: a cache may be thrown away,
        # and a pin that is thrown away is no pin.
        self.host_key_pin_dir = os.path.join(self.spool_dir, "host_keys")
        self.user_key_pin_dir = os.path.join(self.spool_dir, "user_keys")
        self.node_sync_file = os.path.join(self.spool_dir, "node_synced")
        self.node_sync_time_file = os.path.join(self.spool_dir, "node_sync_time")
        self.audit_log_spool_dir = os.path.join(self.spool_dir, "audit_log")
        self.node_joined_file = os.path.join(self.spool_dir, "new_node")
        self.realm_data_file_path = os.path.join(self.cache_dir, "realm-data.json")
        self.sync_status_file_path = os.path.join(self.cache_dir, "sync-status.json")

        self.controld_pidfile = os.path.join(self.pidfile_dir, "otpme-controld.pid")
        self.nsscache_pidfile = os.path.join(self.pidfile_dir, "nsscache-sync.pid")

        self.authd_socket_path = f"socket://{self.sockets_dir}/otpme-authd"
        self.ssod_socket_path = f"socket://{self.sockets_dir}/otpme-ssod"
        self.mgmtd_socket_path = f"socket://{self.sockets_dir}/otpme-mgmtd"
        self.hostd_socket_path = f"socket://{self.sockets_dir}/otpme-hostd"
        self.clusterd_socket_path = f"socket://{self.sockets_dir}/otpme-clusterd"

        # Directory to cache user logins (tokens) for offline usage.
        self.offline_dir = os.path.join(self.cache_dir, "offline")
        # The offline tokens themselves, their used OTPs and counters and
        # the private keys: for root and the OTPme user only, see
        # OfflineToken.set_user(). A screen unlock asks hostd.
        self.offline_token_dir = os.path.join(self.cache_dir, "offline-tokens")
        # Directory to store temporary files for login sessions.
        self.env_dir = os.path.join(self.cache_dir, "env")
        # Directory to cache nsscache(1) files.
        self.nsscache_dir = os.path.join(self.cache_dir, "nsscache")
        # Directory to cache user public keys (sign keys).
        self.sign_key_cache_dir = os.path.join(self.cache_dir, "signers")
        # Directory for SSH key deployment stuff.
        self.ssh_deploy_dir = os.path.join(self.cache_dir, "ssh")
        # Directory to cache SSH authorized_keys files.
        self.authorized_keys_dir = os.path.join(self.ssh_deploy_dir, "authorized_keys")
        # Directory to spool objects nsscache data.
        self.nsscache_spool_dir = os.path.join(self.spool_dir, "nsscache")
        # Directory to spool objects that needs to be updated in nsscache.
        self.nsscache_objects_dir = os.path.join(self.nsscache_spool_dir, "objects")
        # Last synced nsscache revision.
        self.nsscache_sync_file = os.path.join(self.nsscache_spool_dir, "synced_revision")
        # Directory to spool transaction.
        self.transaction_dir = os.path.join(self.spool_dir, "transactions")

        # Default key file, where KEY_COMMAND says nothing. Set without
        # asking before, so KEY_COMMAND never had any effect.
        if not self.key_command:
            key_file = os.path.join(self.config_dir, "otpme.key")
            self.key_command = f"file:/{key_file}"

        # Load disk encryption module.
        try:
            self.disk_encryption_mod = get_module(self.disk_encryption)
        except Exception as e:
            msg = _("Failed to load disk encryption module: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

        # Set debug stuff.
        from otpme.lib import debug
        if self.debug_level("debug_timings") == 1:
            self.print_timing_warnings = True
        if self.debug_level("debug_timings") == 2:
            self.print_timing_results = True
        if self.debug_level("debug_timings") == 3:
            self.print_method_slowness = True

        if self.debug_level("debug_timings") > 0:
            debug.debug_timings = True
        if self.debug_level("method_calls") == 1:
            debug.trace_method_calls = True
        if self.debug_level("type_checking") == 1:
            debug.debug_type_checking = True

        if self.debug_level("method_calls") > 0 \
        or self.debug_level("debug_timings") > 0 \
        or self.debug_level("type_checking") > 0:
            os.environ['OTPME_DEBUG_NEED_DECORATOR'] = "True"

        # Get password from stdin.
        if self.read_stdin_pass and not self.stdin_pass:
            self.stdin_pass = sys.stdin.readline().replace("\n", "")

        # Get system user.
        system_user = self.system_user()

        # Make sure we create all paths before checking if logfile path is valid.
        if system_user == self.user or system_user == "root":
            # Make sure filesystem stuff is sane.
            self.create_paths()
            # Try to get master key.
            if not self.master_key:
                self.master_key = self.get_master_key()

        # Try to get password salt.
        if not self.password_hash_salt:
            self.password_hash_salt = self.get_password_salt()

        # Check if logger instance already exists.
        if configure_logger is None:
            if self.logger:
                configure_logger = False
            else:
                configure_logger = True

            # If this is a config reload we have to re-configure the logger.
            if self.config_reload:
                configure_logger = True

        # Create or reconfigure logger instance.
        if configure_logger:
            self.setup_logger(existing_logger=self.logger, pid=self.my_pid)
        elif self._logger_from_defaults:
            # Built while the modules were imported, before the config
            # file was read: build it again, as it was asked for then,
            # with the log file, level etc. from the file. In place, so
            # what the modules took keeps working.
            self.setup_logger(existing_logger=self._logger)

        if not self.config_reload and self.debug_enabled \
        and (not self.file_logging and not self.use_syslog \
        and not self.use_systemd_log):
            debug_levels_string = []
            for slot in sorted(self.debug_levels):
                level = self.debug_levels[slot]
                x = f"{slot}:{level}"
                debug_levels_string.append(x)
            debug_levels_string = ", ".join(debug_levels_string)
            msg = _("Tracebacks: {print_tracebacks}")
            msg = msg.format(print_tracebacks=self.print_tracebacks)
            message(msg)
            msg = _("Logging to file: {file_logging}")
            msg = msg.format(file_logging=self.file_logging)
            message(msg)
            msg = _("Debug Level: {debug_levels_string}")
            msg = msg.format(debug_levels_string=debug_levels_string)
            message(msg)

        # Reset reload flags.
        self.config_reload = False
        self.user_config_reload = False

        if self.object_caches:
            for cache in self.object_caches:
                # An entry without a ":" ended in an IndexError that
                # named nothing.
                try:
                    object_type, cache_size_str = cache.split(":", 1)
                    cache_size = int(cache_size_str)
                except (TypeError, ValueError) as e:
                    msg = _("Invalid OBJECT_CACHES entry '{entry}': {error}")
                    msg = msg.format(entry=cache, error=e)
                    raise OTPmeException(msg) from e
                self.cache_objects[object_type] = cache_size

        for x in self.default_listen_ports:
            x_port = self.default_listen_ports[x]
            # Listen on the IPv6 wildcard with V6ONLY=0; that's a single
            # dual-stack socket that accepts both v4 and v6 clients.
            x_socket = f"[::]:{x_port}"
            self.listen_sockets[x] = [x_socket]

    def find_conf_para_by_var(self, var_name):
        """ Find config parameter name by variable name. """
        for para_name in self.configfile_var_map:
            x_name = self.configfile_var_map[para_name]
            if var_name != x_name:
                continue
            return para_name

    def get_data_revision(self):
        from otpme.lib import backend
        result = backend.search(object_type="data_revision",
                                attribute="uuid",
                                value="*",
                                return_attributes=['data_revision'])
        if not result:
            return 1
        highest_revision = sorted(result)[-1]
        return highest_revision

    def update_data_revision(self):
        """ Update data revision timestamp. """
        from otpme.lib import backend
        from otpme.lib import locking
        from otpme.lib.classes.data_objects.data_revision import DataRevision
        if self.realm_init:
            return
        lock_id = "update_data_revision"
        lock = locking.acquire_lock(lock_type=self.DATA_REVISION_LOCK_TYPE,
                                                    lock_id=lock_id)
        try:
            result = backend.search(object_type="data_revision",
                                    attribute="uuid",
                                    value="*",
                                    return_type="instance")
            if not result:
                data_revision = DataRevision(realm=self.realm,
                                            site=self.site,
                                            data_revision=time.time())
                data_revision.add()
                return

            default_callback = self.get_callback()
            data_revision = result[0]
            data_revision.data_revision = time.time()
            data_revision._write(callback=default_callback)
        finally:
            lock.release_lock()

    def touch_node_sync_file(self, timestamp=None):
        from otpme.lib import locking
        from otpme.lib import filetools
        lock_id = "handle_node_sync_file"
        lock = locking.acquire_lock(lock_type=self.NODE_SYNC_LOCK_TYPE,
                                                    lock_id=lock_id)
        try:
            if timestamp is None:
                timestamp = time.time()
            # Node sync file.
            x_file = self.node_sync_file
            if not os.path.exists(self.node_sync_file):
                x_file = f"{self.node_sync_file}.tmp"
                filetools.touch(x_file)
            os.utime(x_file, (timestamp, timestamp))
            if not os.path.exists(self.node_sync_file):
                os.rename(x_file, self.node_sync_file)
            # Node sync time file
            x_file = self.node_sync_time_file
            if not os.path.exists(self.node_sync_time_file):
                x_file = f"{self.node_sync_time_file}.tmp"
                filetools.touch(x_file)
            os.utime(x_file, (timestamp, timestamp))
            if not os.path.exists(self.node_sync_time_file):
                os.rename(x_file, self.node_sync_time_file)
        finally:
            lock.release_lock()

    def remove_node_sync_file(self):
        from otpme.lib import locking
        from otpme.lib import filetools
        lock_id = "handle_node_sync_file"
        lock = locking.acquire_lock(lock_type=self.NODE_SYNC_LOCK_TYPE,
                                                    lock_id=lock_id)
        try:
            filetools.delete(self.node_sync_file)
        finally:
            lock.release_lock()

    def remove_node_sync_time_file(self):
        """ Forget when this node was last in sync.

        The time file is what the vote of this node is read from, and it
        stays where the sync file goes: a node the master is writing tree
        objects to is not in sync for a moment, and that must not turn its
        vote into the one of a node that has just come up.

        A node that really has just come up is the case for this: it has
        not synced with the master yet, and the vote it is left with is
        (1 - the daemon start time), which is how the node that has been up
        longest becomes the first master of a fresh realm.
        """
        from otpme.lib import locking
        from otpme.lib import filetools
        lock_id = "handle_node_sync_file"
        lock = locking.acquire_lock(lock_type=self.NODE_SYNC_LOCK_TYPE,
                                                    lock_id=lock_id)
        try:
            filetools.delete(self.node_sync_time_file)
        finally:
            lock.release_lock()

    def get_index_module(self):
        index_path = f"otpme.lib.index.{self.index_type}"
        index = importlib.import_module(index_path)
        return index

    def get_cache_module(self):
        cache_path = f"otpme.lib.cache.{self.cache_type}"
        _cache = importlib.import_module(cache_path)
        return _cache

    def get_cache_region(self, object_type):
        try:
            cache_region = self.cache_regions[object_type]
        except KeyError as err:
            msg = _("No cache region registerd for object type: {object_type}")
            msg = msg.format(object_type=object_type)
            raise OTPmeException(msg) from err
        return cache_region

    def debug_level(self, slot="base", new_level=None):
        """ Get/set debug level. """
        # Set new level.
        if new_level is None:
            # Get current level.
            if self.debug_daemons:
                if self.daemon_name:
                    if self.daemon_name not in self.debug_daemons:
                        return 0
            try:
                level = self.debug_levels[slot]
            except Exception:
                level = 0
            return level
        self.debug_levels[slot] = new_level

    def register_default_acl(self, object_type, acl):
        try:
            default_acls = self.default_acls[object_type]
        except KeyError:
            default_acls = []
            self.default_acls[object_type] = default_acls
        if acl in default_acls:
            msg = _("ACL already registered: {acl}")
            msg = msg.format(acl=acl)
            raise AlreadyRegistered(msg)
        default_acls.append(acl)

    def register_recursive_default_acl(self, object_type, acl):
        try:
            recursive_default_acls = self.recursive_default_acls[object_type]
        except KeyError:
            recursive_default_acls = []
            self.recursive_default_acls[object_type] = recursive_default_acls
        if acl in recursive_default_acls:
            msg = _("ACL already registered: {acl}")
            msg = msg.format(acl=acl)
            raise AlreadyRegistered(msg)
        recursive_default_acls.append(acl)

    def get_default_acls(self, object_type):
        try:
            default_acls = self.default_acls[object_type]
        except KeyError:
            return []
        return default_acls

    def get_recursive_default_acls(self, object_type):
        try:
            recursive_default_acls = self.recursive_default_acls[object_type]
        except KeyError:
            return []
        return recursive_default_acls

    def register_auth_on_action_hook(self, object_type, hook):
        try:
            hooks = self.auth_on_action_hooks[object_type]
        except Exception:
            hooks = []
        if hook in hooks:
            return
        hooks.append(hook)
        self.auth_on_action_hooks[object_type] = hooks

    def register_method(self, name, method):
        """ Register method function. """
        if name in self.methods:
            msg = "Method already registered."
            raise AlreadyRegistered(msg)
        self.methods.append(name)
        return setattr(OTPmeConfig, name, method)

    def register_property(self, name, getx,
        setx=None, delx=None, doc="OTPmeconfig property."):
        """ Register property function. """
        if name in self.properties:
            msg = "Property already registered."
            raise AlreadyRegistered(msg)
        p = property(getx, setx, delx, doc)
        self.properties.append(name)
        return setattr(OTPmeConfig, name, p)

    def reset_removed_parameters(self, merged_config):
        """ Put a parameter that is no longer in the config file back to
        its default, on a reload.

        load() sets only what is in the file. So a parameter that was
        taken out kept the value it had: removing SSO_SERVER="True" and
        reloading left the portal running. Now it is as on a fresh
        start. A command line option stays, it wins over the file
        anyway. An empty value counts as not there, as load() skips it.
        """
        for parameter, var in self.configfile_var_map.items():
            if var in self.command_line_opts:
                continue
            if len(str(merged_config.get(parameter, ""))) > 0:
                continue
            if var not in self.config_var_defaults:
                continue
            try:
                setattr(self, var, copy.deepcopy(self.config_var_defaults[var]))
            except Exception as e:
                msg = _("Unable to set config parameter: {parameter}: {e}")
                msg = msg.format(parameter=parameter, e=e)
                error_message(msg)

    def register_config_var(self, name, vtypes,
        default_value=None, config_file_parameter=None,
        user_config_file_parameter=None, force_main_config=False):
        """ Register config variable. """
        if hasattr(self, name):
            msg = _("Config variable already registered: {name}")
            msg = msg.format(name=name)
            raise AlreadyRegistered(msg)
        if not isinstance(vtypes, list):
            vtypes = [vtypes]
        self.config_var_types[name] = vtypes
        # Only the ones the config file can set are ever put back, see
        # load(). Copied, so a list that is changed later is not the
        # default as well.
        if config_file_parameter:
            self.config_var_defaults[name] = copy.deepcopy(default_value)
        setattr(self, name, default_value)
        # Register config file parameter.
        if config_file_parameter:
            if config_file_parameter in self.configfile_var_map:
                msg = _("Config file parameter already registered: {config_file_parameter}")
                msg = msg.format(config_file_parameter=config_file_parameter)
                raise AlreadyRegistered(msg)
            self.configfile_var_map[config_file_parameter] = name
        # Register user config file parameter.
        if user_config_file_parameter:
            if user_config_file_parameter in self.user_configfile_var_map:
                msg = _("User config file parameter already registered: {user_config_file_parameter}")
                msg = msg.format(user_config_file_parameter=user_config_file_parameter)
                raise AlreadyRegistered(msg)
            self.user_configfile_var_map[user_config_file_parameter] = name
            self.user_configfile_params.append(user_config_file_parameter)
            # Check if this user config parameter should override a global
            # config file paremeter.
            override_global_config = False
            if not force_main_config:
                if user_config_file_parameter in self.configfile_var_map:
                    override_global_config = True
            if override_global_config:
                self.merge_user_configfile_params.append(user_config_file_parameter)

    def register_config_parameter(self, name, ctype,
        default_value=None, valid_values=None, object_types=None,
        getter=None, setter=None, deller=None, warn_if_exists=False,
        default_genner=None, gen_default_on_create=False,
        sensitive=False, admin_only=False, superuser_only=False,
        merging_setter=False, orphans=None, orphans_report_only=False,
        allow_empty=False):
        """ Register config parameter.

        allow_empty: the parameter may be set to an empty value ("" on the
        command line): [] for a list, "" for a str. An empty value stops
        the walk up to the unit and the site in get_config_parameter(), so
        it turns the parameter off for one object while its unit or site
        has it on. Only for parameters whose readers take empty as
        "nothing": for the others an empty value would read as unset and
        bring back their default. The setter does not see the empty value.

        orphans: for a parameter that keeps UUIDs of other objects. A
        function that gets the stored value and gives back the entries of
        it that point at an object that is gone (for a single UUID that
        UUID). remove_orphans() asks it and takes each one out the way
        "config -d <object> <parameter> <entry>" does, through
        set_config_param(), so setter, deller and the rules of a site
        apply. See otpme_object.uuid_orphans() and trust_orphans().

        orphans_report_only: remove_orphans() says what <orphans> found but
        changes nothing, for a value whose change has to be done by hand
        (password_store_members: its signatures would no longer fit).

        merging_setter: the setter builds the whole new value itself, also
        when a value is added (-a) or removed (-d <value>). It gets the
        object (config_object) and the append or delete flag, and what it
        returns replaces the stored value. For a parameter whose stored
        value is not a plain list, e.g. password_store_members, which keeps
        the signatures of its members along with them.

        sensitive: the parameter value is a secret (e.g. a password) and must
        not be written to the object changelog in cleartext.

        admin_only: the parameter may only be changed by an admin, no matter
        which ACLs someone holds on the object. For parameters whose effect
        reaches beyond the object they are set on (e.g. a filesystem path or
        a reference to a privileged object), where an ACL on that object says
        nothing about whether the value is acceptable. Enforced centrally in
        set_config_param(), so it also covers deletion and parameters that
        have no setter to put the check in.

        superuser_only: the same, but only the admin token of the site may
        change it (Token.is_superuser()), not every token in the ADMIN role.
        For parameters that set a boundary the admins of the site are kept
        inside of, such as share_root.

        gen_default_on_create: run <default_genner> while the object is being
        created, so the parameter starts out with a value the way one with a
        fixed <default_value> does. Off by default, because a genner is not
        automatically something to run unasked: private_key_backup_key asks
        the client for an RSA key pair through the callback, and it is the
        escrow key for every PIV token below that object. Read by
        Site.set_default_config_params().
        """
        if object_types is None:
            object_types = []
        if name in self.valid_config_params:
            msg = _("Config parameter already registered: {name}")
            msg = msg.format(name=name)
            raise AlreadyRegistered(msg)
        self.valid_config_params[name] = {
                                            'type'              : ctype,
                                            'default'           : default_value,
                                            'valid_values'      : valid_values,
                                            'object_types'      : object_types,
                                            'getter'            : getter,
                                            'setter'            : setter,
                                            'deller'            : deller,
                                            'default_genner'    : default_genner,
                                            'gen_default_on_create' : gen_default_on_create,
                                            'warn_if_exists'    : warn_if_exists,
                                            'sensitive'         : sensitive,
                                            'admin_only'        : admin_only,
                                            'superuser_only'    : superuser_only,
                                            'merging_setter'    : merging_setter,
                                            'orphans'           : orphans,
                                            'orphans_report_only' : orphans_report_only,
                                            'allow_empty'       : allow_empty,
                                        }
    def get_config_parameter(self, name):
        try:
            parameter_data = self.valid_config_params[name]
        except KeyError as err:
            msg = _("Invalid config parameter: {name}")
            msg = msg.format(name=name)
            raise NotRegistered(msg) from err
        return parameter_data

    def get_config_parameters(self, object_type):
        config_parameters = []
        for name in self.valid_config_params:
            object_types = self.valid_config_params[name]['object_types']
            if object_type not in object_types:
                continue
            config_parameters.append(name)
        return config_parameters

    def register_ssh_token(self, token_type):
        """ Register ssh token. """
        if token_type in self.ssh_token_types:
            msg = _("Token type already registered: {token_type}")
            msg = msg.format(token_type=token_type)
            raise AlreadyRegistered(msg)
        self.ssh_token_types.append(token_type)

    def get_ssh_token_types(self):
        """ Get ssh token types. """
        return list(self.ssh_token_types)

    def register_smartcard_type(self, smartcard_type, client_handler, server_handler):
        """ Register supported smartcard type. """
        if smartcard_type in self.supported_smartcards:
            msg = _("Smartcard type already registered: {smartcard_type}")
            msg = msg.format(smartcard_type=smartcard_type)
            raise AlreadyRegistered(msg)
        self.supported_smartcards[smartcard_type] = {}
        self.supported_smartcards[smartcard_type]['client_handler'] = client_handler
        self.supported_smartcards[smartcard_type]['server_handler'] = server_handler

    def get_smartcard_handler(self, smartcard_type):
        """ Get supported smartcard handlers. """
        if smartcard_type not in self.supported_smartcards:
            from otpme.lib.register import register_module
            register_module("otpme.lib.smartcard")
        try:
            client_handler = self.supported_smartcards[smartcard_type]['client_handler']
            server_handler = self.supported_smartcards[smartcard_type]['server_handler']
        except KeyError as err:
            msg = _("Smartcard type not registered: {smartcard_type}")
            msg = msg.format(smartcard_type=smartcard_type)
            raise NotRegistered(msg) from err
        return client_handler, server_handler

    def get_supported_smartcards(self):
        """ Get list with supported smartcard types. """
        if not self.supported_smartcards:
            from otpme.lib.register import register_module
            register_module("otpme.lib.smartcard")
        return list(self.supported_smartcards)

    def get_ldap_settings(self, object_type):
        """ Return sub object types.. """
        try:
            ldap_settings = self.ldap_object_types[object_type]
        except Exception:
            ldap_settings = {}
        return ldap_settings

    def get_sub_object_types(self, object_type):
        """ Return sub object types.. """
        try:
            sub_types = self.sub_object_types[object_type]
        except Exception:
            sub_types = []
        return sub_types

    def register_object_type(self, object_type, tree_object=None,
        backend_object=True, uniq_name=False, object_cache=False,
        cache_region=None, add_before=None, add_after=None,
        sync_before=None, sync_after=None, backup_attributes=None,
        version=1):
        """ Register object type.

        <version> is the version of the object config this code writes
        for the type: of the fields every object of the type has. What
        only a sub type has is counted on its own, see
        register_sub_object_type().
        """
        if add_before is None:
            add_before = []
        if add_after is None:
            add_after = []
        if sync_before is None:
            sync_before = []
        if sync_after is None:
            sync_after = []
        if tree_object:
            object_list = self.tree_object_types
        else:
            object_list = self.flat_object_types
        if object_type in object_list:
            msg = _("Object type already registered: {object_type}")
            msg = msg.format(object_type=object_type)
            raise AlreadyRegistered(msg)
        object_list.append(object_type)
        self.object_types = self.tree_object_types + self.flat_object_types
        self.object_versions[object_type] = version
        if backup_attributes:
            self.backup_attributes[object_type] = backup_attributes
        if backend_object:
            if object_type not in self.backend_object_types:
                self.backend_object_types.append(object_type)
        if uniq_name:
            if object_type in self.name_uniq_objects:
                msg = _("Object type already registered: {object_type}")
                msg = msg.format(object_type=object_type)
                raise AlreadyRegistered(msg)
            self.name_uniq_objects.append(object_type)
        if object_type in self.cache_regions:
            msg = _("Object type already registered: {object_type}")
            msg = msg.format(object_type=object_type)
            raise AlreadyRegistered(msg)
        # Do not override config file cache settings.
        if object_type not in self.cache_objects:
            self.cache_objects[object_type] = object_cache
        self.cache_regions[object_type] = cache_region
        # Object add order.
        if object_type in self._object_add_order:
            msg = _("Object type already registered: {object_type}")
            msg = msg.format(object_type=object_type)
            raise AlreadyRegistered(msg)
        self._object_add_order[object_type] = {}
        self._object_add_order[object_type]['before'] = add_before
        self._object_add_order[object_type]['after'] = add_after
        self._object_sync_order[object_type] = {}
        self._object_sync_order[object_type]['before'] = sync_before
        self._object_sync_order[object_type]['after'] = sync_after

    def get_object_version(self, object_type):
        """ The config version this code writes for an object type.

        1 for a type nobody registered: that is what a config was
        before versions were counted, and every object is loaded
        through here.
        """
        return self.object_versions.get(object_type, 1)

    def get_sub_object_version(self, object_type, stype):
        """ The config version this code writes for a sub type. """
        return self.sub_object_versions.get((object_type, stype), 1)

    def get_config_versions(self):
        """ Every config version this code writes, in one dict.

        By object type ("token") and by sub type ("token:hotp"), which
        is how a site says what it stores (Site.config_versions) and a
        node what its code can read (Node.config_versions).
        """
        config_versions = {}
        for object_type in self.object_types:
            config_versions[object_type] = self.get_object_version(object_type)
            for stype in self.get_sub_object_types(object_type):
                key = f"{object_type}:{stype}"
                config_versions[key] = self.get_sub_object_version(object_type,
                                                                    stype)
        return config_versions

    def register_sub_object_type(self, object_type, stype, version=1):
        """ Register sub object type (e.g. token type).

        <version> is the version of the object config this code writes
        for the fields only this sub type has.
        """
        try:
            sub_types = self.sub_object_types[object_type]
        except Exception:
            sub_types = []
        if stype in sub_types:
            msg = _("Sub object type already registered: {object_type}: {stype}")
            msg = msg.format(object_type=object_type, stype=stype)
            raise AlreadyRegistered(msg)
        sub_types.append(stype)
        self.sub_object_types[object_type] = sub_types
        self.sub_object_versions[(object_type, stype)] = version

    def register_ldap_object(self, object_type,
        default_scope="one", scopes=None):
        """ Register LDAP object type. """
        if scopes is None:
            scopes = ['sub', 'one', 'base']
        if object_type in self.ldap_object_types:
            msg = _("LDAP object type already registered: {object_type}")
            msg = msg.format(object_type=object_type)
            raise AlreadyRegistered(msg)
        settings = {'default_scope':default_scope, 'scopes':scopes}
        self.ldap_object_types[object_type] = settings

    def get_backup_attributes(self, object_type):
        if object_type not in self.backup_attributes:
            msg = _("Object type backup attributes not registered: {object_type}")
            msg = msg.format(object_type=object_type)
            raise NotRegistered(msg)
        backup_attributes = list(self.backup_attributes[object_type])
        return backup_attributes

    def handle_post_object_registration(self):
        """
        Handle post object registration stuff. This method must be run
        AFTER all object have been registered! (e.g. in register module)
        """
        if "token" not in self.sub_object_types:
            return
        # Update valid values list with registered token types.
        self.valid_config_params['default_token_type']['valid_values'] = self.sub_object_types['token']

    def get_base_objects(self, object_type, early=False):
        """ Return sorted base objects. """
        try:
            x_objects = dict(self.base_objects[object_type])
        except Exception:
            return {}
        x_sort = lambda x: x_objects[x]['pos']
        x_objects_sorted = sorted(x_objects, key=x_sort)
        ordered_dict = collections.OrderedDict()
        for x in x_objects_sorted:
            x_early = x_objects[x]['early']
            if x_early != early:
                continue
            ordered_dict[x] = dict(x_objects[x])
        return ordered_dict

    def register_base_object(self, object_type, name, stype=None,
        pos=None, template=False, call_methods=None, post_methods=None,
        post_register_method=None, attributes=None, early=False,
        no_acls=False):
        """ Register base object.

        <no_acls> is for a unit whose ACLs are set by hand and by nobody
        else: it gets none when the site is added, neither the ones of
        the site nor the ones the site hands to all of its units (see
        Site.add_acls()). The unit of the password objects is one.
        """
        if call_methods is None:
            call_methods = []
        if post_methods is None:
            post_methods = []
        if attributes is None:
            attributes = {}
        try:
            x_objects = self.base_objects[object_type]
        except Exception:
            x_objects = {}
        if name in x_objects:
            o_type = f"{object_type[0].upper()}{object_type[1:]}"
            msg = _("{o_type} already registered: {name}")
            msg = msg.format(o_type=o_type, name=name)
            raise AlreadyRegistered(msg)
        if pos is None:
            pos = 0
            while True:
                found_collision = False
                for x in x_objects:
                    x_pos = x_objects[x]['pos']
                    if x_pos == pos:
                        found_collision = True
                        break
                if not found_collision:
                    break
                pos += 1
        x_objects[name] = {
                        'pos'                           : pos,
                        'type'                          : stype,
                        'early'                         : early,
                        'no_acls'                       : no_acls,
                        'template'                      : template,
                        'attributes'                    : attributes,
                        'call_methods'                  : list(call_methods),
                        'post_methods'                  : list(post_methods),
                        }
        self.base_objects[object_type] = x_objects
        if post_register_method is not None:
            self._post_register_methods.append(post_register_method)

    def handle_post_base_object_registration(self):
        """
        Handle post object registration stuff. This method must be run
        AFTER all objects have been registered! (e.g. in register module)
        """
        for x_method in self._post_register_methods:
            x_method(self)

    def get_default_unit(self, object_type):
        """ Get default unit for object type. """
        try:
            default_unit = self.default_units[object_type]
        except Exception:
            msg = _("No default unit configured for object type: {object_type}")
            msg = msg.format(object_type=object_type)
            raise OTPmeException(msg) from None
        return default_unit

    def register_default_unit(self, object_type, unit_path):
        """ Register default unit for object type. """
        if object_type in self.default_units:
            msg = _("Default unit for object type already registered: {object_type}: {unit_path}")
            msg = msg.format(object_type=object_type, unit_path=unit_path)
            raise AlreadyRegistered(msg)
        self.default_units[object_type] = unit_path

    def get_internal_objects(self, object_type):
        """ Return sorted internal objects. """
        x_objects = dict(self.internal_objects[object_type])
        x_sort = lambda x: x_objects[x]['pos']
        x_objects_sorted = sorted(x_objects, key=x_sort)
        ordered_dict = collections.OrderedDict()
        for x in x_objects_sorted:
            ordered_dict[x] = dict(x_objects[x])
        return ordered_dict

    def register_internal_object(self, object_type, name, stype=None, pos=None):
        """ Register internal object. """
        try:
            x_objects = self.internal_objects[object_type]
        except Exception:
            x_objects = {}
        if name in x_objects:
            o_type = f"{object_type[0].upper()}{object_type[1:]}"
            msg = _("{o_type} already registered: {name}")
            msg = msg.format(o_type=o_type, name=name)
            raise AlreadyRegistered(msg)
        if pos is None:
            pos = 0
            while True:
                found_collision = False
                for x in x_objects:
                    x_pos = x_objects[x]['pos']
                    if x_pos == pos:
                        found_collision = True
                        break
                if not found_collision:
                    break
                pos += 1
        x_objects[name] = {
                        'pos'   : pos,
                        'type'  : stype,
                        }
        self.internal_objects[object_type] = x_objects

    def register_per_site_object(self, object_type, object_name):
        """ Register user that will exist per site. """
        try:
            per_site_objects = self.per_site_objects[object_type]
        except Exception:
            per_site_objects = []
        if object_name in per_site_objects:
            msg = _("Per site {object_type} already registered: {object_name}")
            msg = msg.format(object_type=object_type, object_name=object_name)
            raise AlreadyRegistered(msg)
        per_site_objects.append(object_name)
        self.per_site_objects[object_type] = per_site_objects

    def get_per_site_objects(self, object_type):
        """ Get per site objects. """
        try:
            per_site_objects = list(self.per_site_objects[object_type])
        except Exception:
            per_site_objects = []
        return per_site_objects

    def register_object_template(self, object_type, object_name):
        """ Register object template. """
        try:
            current_template = self.object_templates[object_type]
        except KeyError:
            current_template = None
        if current_template == object_name:
            msg = _("Object template already registered: {object_name}")
            msg = msg.format(object_name=object_name)
            raise AlreadyRegistered(msg)
        self.object_templates[object_type] = object_name

    def get_object_template(self, object_type):
        """ Get object template. """
        try:
            object_template = self.object_templates[object_type]
        except KeyError:
            return
        return object_template

    def get_default_policies(self, object_type):
        """ Get default policies to be added to new objects. """
        try:
            default_policies = self.default_policies[object_type]
        except Exception:
            default_policies = {}
        return default_policies

    def register_default_policy(self, object_type, policy_name, objects=None):
        """ Register default policy to be added to new objects. """
        if objects is None:
            objects = []
        try:
            default_policies = self.default_policies[object_type]
        except Exception:
            default_policies = {}
        try:
            policy_objects = default_policies[policy_name]
        except Exception:
            policy_objects = []
        if policy_name in default_policies:
            msg = _("Default policy already registered: {object_type}: {policy_name}")
            msg = msg.format(object_type=object_type, policy_name=policy_name)
            raise AlreadyRegistered(msg)
        for x in objects:
            if x in policy_objects:
                continue
            policy_objects.append(x)
        default_policies[policy_name] = policy_objects
        self.default_policies[object_type] = default_policies

    def register_dn_attribute(self, object_type, dn_attribute):
        """ Register DN attribute. """
        try:
            x_dn_attr = self.dn_attributes[object_type]
        except Exception:
            x_dn_attr = None
        if x_dn_attr and x_dn_attr != dn_attribute:
            msg = _("DN attribute already registered: {object_type}: {x_dn_attr}")
            msg = msg.format(object_type=object_type, x_dn_attr=x_dn_attr)
            raise AlreadyRegistered(msg)
        self.dn_attributes[object_type] = dn_attribute

    def get_default_extensions(self, object_type):
        """ Get default extensions to be added to new objects. """
        try:
            default_extensions = self.default_extensions[object_type]
        except Exception:
            default_extensions = []
        return default_extensions

    def register_default_extension(self, object_type, extension_name):
        """ Register default extension to be added to new objects. """
        try:
            default_extensions = self.default_extensions[object_type]
        except Exception:
            default_extensions = []
        if extension_name in default_extensions:
            msg = _("Default extension already registered: {object_type}: {extension_name}")
            msg = msg.format(object_type=object_type, extension_name=extension_name)
            raise AlreadyRegistered(msg)
        default_extensions.append(extension_name)
        self.default_extensions[object_type] = default_extensions

    def register_extension(self, extension):
        """ Register OTPme extension. """
        if extension in self.extensions:
            msg = _("Extension already registered: {extension}")
            msg = msg.format(extension=extension)
            raise AlreadyRegistered(msg)
        self.extensions.append(extension)

    def get_ldif_attributes(self, extension, object_type):
        """ Get LDIF attributes of extension. """
        try:
            ext_attrs = list(self.attribute_types[extension][object_type])
        except Exception:
            ext_attrs = []
        return ext_attrs

    def register_ldif_attribute(self, extension, object_type, attribute):
        """ Register LDIF attribute of extension. """
        try:
            self.attribute_types[extension]
        except Exception:
            self.attribute_types[extension] = {}
        try:
            self.attribute_types[extension][object_type]
        except Exception:
            self.attribute_types[extension][object_type] = []
        # Get already registered extension attributes.
        extension_attributes = self.attribute_types[extension][object_type]
        if attribute in extension_attributes:
            msg = _("LDIF attribute already registered: {extension}: {attribute}")
            msg = msg.format(extension=extension, attribute=attribute)
            raise AlreadyRegistered(msg)
        extension_attributes.append(attribute)
        self.attribute_types[extension][object_type] = extension_attributes

    def register_index_attribute(self, attribute, ldif=False, sync=None,
        object_types=None):
        """ Register attribute to be added to the search index.

        <sync> says which views this attribute is part of: True for
        every one of them, or the names OTPmeObject.get_sync_audiences()
        uses. False, or an empty list, keeps it on the site that owns
        the object.

        It is asked for, rather than defaulted, so that adding an index
        attribute is a decision about where it goes. True is the answer
        that changes nothing and is the honest one for an attribute
        nobody has looked at yet.

        <object_types> says which object types the answer is for, and
        the attribute is registered where those types set it. Several
        object types set the same attribute -- the access group, the
        group, the role, the share and the vlan all set host -- and one
        answer for all of them is one answer too few as soon as two of
        them need different ones. Each names its own.

        "all" is the other case: an attribute every object writes,
        through a method of the base class, where the answer is the
        same for each. realm_uuid is one. Listing every type there
        would be the same sentence over and over, and one the next
        object type would be added without. It is spelled out rather
        than left off so that nothing said is a mistake, not a default.
        """
        if ldif:
            index_name = f"ldif:{attribute}"
            registered = attribute in self.ldap_index_attributes
        else:
            index_name = attribute
            registered = attribute in self.otpme_index_attributes
        if registered:
            # Registering it again is how an object type says something
            # of its own about an attribute somebody else registered.
            # Without that it is the same mistake twice.
            if object_types is None:
                msg = _("Index attribute already registered: {attribute}")
                msg = msg.format(attribute=attribute)
                raise AlreadyRegistered(msg)
        elif ldif:
            self.ldap_index_attributes.append(attribute)
        else:
            self.otpme_index_attributes.append(attribute)

        if sync is None:
            sync = True
        if sync is True:
            attribute_sync = True
        elif not sync:
            attribute_sync = []
        else:
            attribute_sync = list(sync)

        if object_types == "all":
            self.index_attribute_all_types.append(index_name)
            self.index_attribute_sync[index_name] = attribute_sync
        elif object_types is None:
            self.index_attribute_sync[index_name] = attribute_sync
        else:
            for object_type in object_types:
                try:
                    type_sync = self.index_attribute_sync_by_type[object_type]
                except KeyError:
                    type_sync = {}
                    self.index_attribute_sync_by_type[object_type] = type_sync
                type_sync[index_name] = attribute_sync

        # Merged list of attributes that can be searched via the (file backend) index.
        self.index_attributes = self.otpme_base_attributes \
                            + self.otpme_index_attributes \
                            + [f"ldif:{i}" for i in self.ldap_index_attributes]

    def get_encryption_module(self, enc_type):
        """ Get encryption module. """
        if enc_type not in self.supported_encryption_types:
            msg = _("Unsupported encryption type: {enc_type}")
            msg = msg.format(enc_type=enc_type)
            raise UnsupportedEncryptionType(msg)
        enc_mod = self.supported_encryption_types[enc_type]['enc_mod']
        return enc_mod

    def register_encryption_type(self, enc_type, enc_mod, before=None, after=None):
        """ Register hash type. """
        if before is None:
            before = []
        if after is None:
            after = []
        if enc_type in self.supported_encryption_types:
            msg = _("Encryption type already registered: {enc_type}")
            msg = msg.format(enc_type=enc_type)
            raise AlreadyRegistered(msg)
        self.supported_encryption_types[enc_type] = {}
        self.supported_encryption_types[enc_type]['after'] = after
        self.supported_encryption_types[enc_type]['before'] = before
        self.supported_encryption_types[enc_type]['enc_mod'] = enc_mod

    def get_encoding_module(self, enc_type):
        """ Get encoding module. """
        if enc_type not in self.supported_encoding_types:
            msg = _("Unsupported encoding type: {enc_type}")
            msg = msg.format(enc_type=enc_type)
            raise UnsupportedEncodingType(msg)
        enc_mod = self.supported_encoding_types[enc_type]
        return enc_mod

    def register_encoding_type(self, enc_type, enc_mod):
        """ Register encoding type. """
        if enc_type in self.supported_encoding_types:
            msg = _("Encoding type already registered: {enc_type}")
            msg = msg.format(enc_type=enc_type)
            raise AlreadyRegistered(msg)
        self.supported_encoding_types[enc_type] = enc_mod

    def get_compression_module(self, enc_type):
        """ Get compression module. """
        if enc_type not in self.supported_compression_types:
            msg = _("Unsupported compression type: {enc_type}")
            msg = msg.format(enc_type=enc_type)
            raise UnsupportedCompressionType(msg)
        enc_mod = self.supported_compression_types[enc_type]
        return enc_mod

    def register_compression_type(self, ctype, cmod):
        """ Register compression type. """
        if ctype in self.supported_compression_types:
            msg = _("Compression type already registered: {ctype}")
            msg = msg.format(ctype=ctype)
            raise AlreadyRegistered(msg)
        self.supported_compression_types[ctype] = cmod

    def register_file_compression_type(self, ctype, cmod):
        """ Register compression type for whole files. """
        if ctype in self.supported_file_compression_types:
            msg = _("File compression type already registered: {ctype}")
            msg = msg.format(ctype=ctype)
            raise AlreadyRegistered(msg)
        self.supported_file_compression_types[ctype] = cmod

    def get_ecdh_curves(self):
        """ Get supported ECDH curves ordered by strength. """
        from otpme.lib import stuff
        order_data = dict(self.supported_ecdh_curves)
        ecdh_curves = stuff.order_data_by_deps(order_data)
        return ecdh_curves

    def register_ecdh_curve(self, ecdh_curve, before=None, after=None):
        """ Register ECDH curve. """
        if before is None:
            before = []
        if after is None:
            after = []
        if ecdh_curve in self.supported_ecdh_curves:
            msg = _("ECDH curve already registered: {ecdh_curve}")
            msg = msg.format(ecdh_curve=ecdh_curve)
            raise AlreadyRegistered(msg)
        self.supported_ecdh_curves[ecdh_curve] = {}
        self.supported_ecdh_curves[ecdh_curve]['after'] = after
        self.supported_ecdh_curves[ecdh_curve]['before'] = before

    def get_ec_signing_curves(self):
        """ Get supported EC signing curves ordered by strength. """
        from otpme.lib import stuff
        order_data = dict(self.supported_ec_signing_curves)
        signing_curves = stuff.order_data_by_deps(order_data)
        return signing_curves

    def register_ec_signing_curve(self, signing_curve, before=None, after=None):
        """ Register EC signing curve (ECDSA/EdDSA). """
        if before is None:
            before = []
        if after is None:
            after = []
        if signing_curve in self.supported_ec_signing_curves:
            msg = _("EC signing curve already registered: {signing_curve}")
            msg = msg.format(signing_curve=signing_curve)
            raise AlreadyRegistered(msg)
        self.supported_ec_signing_curves[signing_curve] = {}
        self.supported_ec_signing_curves[signing_curve]['after'] = after
        self.supported_ec_signing_curves[signing_curve]['before'] = before

    def get_hash_types(self):
        """ Get supported hash types ordered by strength. """
        from otpme.lib import stuff
        order_data = dict(self.supported_hash_types)
        hash_types_ordered = stuff.order_data_by_deps(order_data)
        return hash_types_ordered

    def get_hash_function(self, hash_type):
        """ Get hash function. """
        if hash_type not in self.supported_hash_types:
            msg = _("Unsupported hash type: {hash_type}")
            msg = msg.format(hash_type=hash_type)
            raise UnsupportedHashType(msg)
        hash_func = self.supported_hash_types[hash_type]['hash_function']
        return hash_func

    def get_hash_type_default_otps(self, hash_type):
        """ Get default options for hash type. """
        if hash_type not in self.supported_hash_types:
            msg = _("Unsupported hash type: {hash_type}")
            msg = msg.format(hash_type=hash_type)
            raise UnsupportedHashType(msg)
        default_opts = self.supported_hash_types[hash_type]['default_opts']
        return default_opts

    def get_hash_type_config_opts(self, hash_type):
        """ Get hash type config options. """
        if hash_type not in self.supported_hash_types:
            msg = _("Unsupported hash type: {hash_type}")
            msg = msg.format(hash_type=hash_type)
            raise UnsupportedHashType(msg)
        config_opts = self.supported_hash_types[hash_type]['config_opts']
        return config_opts

    def register_hash_type(self, hash_type, hash_func, default_opts=None,
        config_opts=None, before=None, after=None):
        """ Register hash type. """
        if before is None:
            before = []
        if after is None:
            after = []
        if hash_type in self.supported_hash_types:
            msg = _("Hash algorithm already registered: {hash_type}")
            msg = msg.format(hash_type=hash_type)
            raise AlreadyRegistered(msg)
        self.supported_hash_types[hash_type] = {}
        self.supported_hash_types[hash_type]['after'] = after
        self.supported_hash_types[hash_type]['before'] = before
        self.supported_hash_types[hash_type]['hash_function'] = hash_func
        self.supported_hash_types[hash_type]['default_opts'] = default_opts
        self.supported_hash_types[hash_type]['config_opts'] = config_opts

    def get_otpme_daemons(self):
        """ Get OTPme daemons. """
        return list(self.daemons)

    def register_otpme_daemon(self, daemon):
        """ Register OTPme daemon. """
        if daemon in self.daemons:
            msg = _("Daemon already registered: {daemon}")
            msg = msg.format(daemon=daemon)
            raise AlreadyRegistered(msg)
        self.daemons.append(daemon)

    def get_otpme_protocols(self, daemon, server=False):
        """ Get supported OTPme protocols. """
        if server:
            ptype = "server"
        else:
            ptype = "client"
        try:
            daemon_protos = self.supported_protocols[daemon][ptype]
        except Exception:
            daemon_protos = []
        return daemon_protos

    def register_otpme_protocol(self, daemon, protocol, server=False):
        """ Register supported OTPme protocol. """
        if server:
            ptype = "server"
        else:
            ptype = "client"
        try:
            daemon_protos = self.supported_protocols[daemon][ptype]
        except Exception:
            daemon_protos = []
        if protocol in daemon_protos:
            msg = _("Protocol already registered: {protocol}")
            msg = msg.format(protocol=protocol)
            raise AlreadyRegistered(msg)
        daemon_protos.append(protocol)
        if not daemon in self.supported_protocols:
            self.supported_protocols[daemon] = {}
        self.supported_protocols[daemon][ptype] = daemon_protos

    def get_sync_object_types(self, host_type):
        """ Get object types to sync. """
        try:
            sync_object_types = copy.deepcopy(self.sync_object_types[host_type])
        except Exception:
            msg = _("Host type not registered for sync: {host_type}")
            msg = msg.format(host_type=host_type)
            raise NotRegistered(msg) from None
        return sync_object_types

    def register_object_sync(self, host_type, object_type):
        """ Register object type to be synced between hosts/nodes. """
        try:
            sync_object_types = self.sync_object_types[host_type]
        except Exception:
            sync_object_types = []
        if object_type in sync_object_types:
            msg = _("Object type already registered for sync: {object_type}")
            msg = msg.format(object_type=object_type)
            raise AlreadyRegistered(msg)
        sync_object_types.append(object_type)
        self.sync_object_types[host_type] = sync_object_types

    def get_cluster_object_types(self):
        """ Get object types to cluster. """
        cluster_object_types = copy.deepcopy(self.cluster_object_types)
        return cluster_object_types

    def register_cluster_sync(self, object_type):
        """ Register object type to be clustered between nodes. """
        if object_type in self.cluster_object_types:
            msg = _("Object type already registered for clustering: {object_type}")
            msg = msg.format(object_type=object_type)
            raise AlreadyRegistered(msg)
        self.cluster_object_types.append(object_type)

    # The other end going away is something that happens, not a mistake
    # to be caught in the act. Re-raising one takes away the retry that
    # was going to deal with it and kills the process that was going to
    # do the retrying, which is how a single dropped connection stopped
    # a cluster from syncing again until somebody noticed.
    connection_exceptions = (
                        ConnectionError,
                        ConnectionTimeout,
                        ConnectionQuit,
                        )

    def raise_exception(self, message=None):
        """ Raise exceptions if requested (-de) and print info.

        Never for a connection error, whatever -dee says.
        """
        if not self.raise_exceptions:
            return
        if isinstance(sys.exc_info()[1], self.connection_exceptions):
            return
        import inspect
        #for i in range(0, len(inspect.stack())):
        #    print(inspect.stack()[i][3])
        msg = _("WARNING!!!!! Raising exceptions is enabled (-dee). This exception would not occur in normal operation mode!")
        error_message(msg)
        now = datetime.datetime.now()
        now = now.strftime('%Y-%m-%d %H:%M:%S,%f')[:-3]
        msg = _("Exception time: {now}")
        msg = msg.format(now=now)
        error_message(msg)
        msg = _("Exception PID: {pid}")
        msg = msg.format(pid=os.getpid())
        error_message(msg)
        msg = _("Exception daemon: {daemon_name}")
        msg = msg.format(daemon_name=self.daemon_name)
        error_message(msg)
        # Get the line we where called from.
        caller_frame = inspect.currentframe()
        if caller_frame is not None:
            caller_frame = caller_frame.f_back
        if caller_frame is not None:
            msg = _("Exception caller: {file}:{line} ({method})")
            msg = msg.format(file=caller_frame.f_code.co_filename,
                            line=caller_frame.f_lineno,
                            method=caller_frame.f_code.co_name)
            error_message(msg)
        ## What was raised. Without it the lines above say where, but
        ## not what, and the caller may catch it without a word.
        #import traceback
        #exc_type, exc_value, exc_tb = sys.exc_info()
        #if exc_type is not None:
        #    msg = _("Exception: {exc_type}: {exc_value}")
        #    msg = msg.format(exc_type=exc_type.__name__, exc_value=exc_value)
        #    error_message(msg)
        #    # Where it was raised: from the method that caught it down to
        #    # the line that raised it.
        #    if exc_tb is not None:
        #        raised_at = "".join(traceback.format_tb(exc_tb))
        #        error_message(raised_at.rstrip())
        ## And a few of the callers above the method that caught it. Not
        ## all of them: in a daemon the stack runs back through every fork
        ## to the start of controld, dozens of lines that say nothing,
        ## on every exception.
        #if caller_frame is not None:
        #    stack = "".join(traceback.format_stack(caller_frame,
        #                                        limit=RAISE_EXCEPTION_CALLERS))
        #    error_message(_("Called from:"))
        #    error_message(stack.rstrip())
        if message is not None:
            error_message(message)
        ##from otpme.lib import debug
        ##debug.trace()

        #import traceback, sys
        #exc_type, exc_value, exc_traceback = sys.exc_info()
        #traceback.print_tb(exc_traceback, limit=1, file=sys.stdout)
        try:
            raise
        except RuntimeError:
            pass

    def get_callback(self):
        """ Get default callback. """
        from otpme.lib.job.callback import JobCallback
        # The default callback is used in many classes as default and will be set
        # to a "real" callback that can be used to send messages etc. to the user.
        # For example when the User().delete() method is called from within the
        # management daemon a JobCallback() is passed to it that can ask the user
        # for confirmation, return the deletion status etc. But the default
        # callback is not intended to do such things. It is intended to be used as
        # a replacement for "return" and "raise Exception()" when the same method
        # is used non-interactive (as API). This way we can prevent many if:else
        # statments e.g. to check if we have to return a "Cannot delete User."
        # message when called from an interactive session or raise an exception when
        # called as API.
        default_callback = JobCallback(name="default_callback")
        return default_callback

    def use_user_config(self):
        """ Whether the config file of the user is merged in.

        Not for the daemons, which run as root or as the OTPme user.
        But otpme-agent is a daemon that runs as the user, and it loads
        the config again once it is one: without the user config it
        lost PINENTRY and LANGUAGE of the user for its prompts. """
        if not self.daemon_mode:
            return True
        return self.system_user() not in ("root", self.user)

    def system_user(self):
        """ get current system user we run as.

        That is the real user, but root only with the rights of root.
        FreeRADIUS loads our module with the real user root and the
        effective one FREERADIUS_USER, and gives up root only after:
        taken for root, the module set the permissions of our
        directories and got "Operation not permitted". The other way
        round (sudo, su: the real user a user, the effective one root)
        it stays the real user.
        """
        import pwd
        from otpme.lib import stuff
        pid = os.getpid()
        pid_user = stuff.get_pid_user(pid)
        euid = os.geteuid()
        if pid_user == "root" and euid != 0:
            pid_user = pwd.getpwuid(euid).pw_name
        return pid_user

    def system_group(self):
        """ Get current system group we run as, see system_user(). """
        import grp
        from otpme.lib import stuff
        pid = os.getpid()
        pid_group = stuff.get_pid_group(pid)
        egid = os.getegid()
        if pid_group == "root" and egid != 0:
            pid_group = grp.getgrgid(egid).gr_name
        return pid_group

    @property
    def login_user(self):
        if self._login_user:
            return self._login_user
        # Get login user from agent.
        self._login_user = self.get_login_user()
        return self._login_user

    @login_user.setter
    def login_user(self, login_user):
        self._login_user = login_user

    def auth_object_checked(self, name, checked=False):
        """ Have we already looked whether the auth object changed?

        The user and the token of the request are read again when they
        changed since they were put here, which takes a search in the
        index. Doing that on every read of the property is what it used
        to do, and these are read a lot: verify() asks for the token on
        every single ACL it checks. A command that walks a tree paid a
        query to the database for each of them.

        Once is enough. The token and the user belong to the request,
        they live in the thread or in the process that handles it, and
        this mark lives with them -- setting either clears it. What it
        costs: one that is changed while a long job runs is noticed by
        the next job and not by this one.
        """
        mark = f"_{name}_checked"
        if self.proc_mode == "threading":
            if checked:
                setattr(self.thread_data, mark, True)
                return False
            return getattr(self.thread_data, mark, False)
        if checked:
            setattr(self, mark, True)
            return False
        return getattr(self, mark, False)

    @property
    def auth_user(self):
        from otpme.lib import backend
        if self.proc_mode == "threading":
            if not hasattr(self.thread_data, "auth_user"):
                self.thread_data.auth_user = None
            if not self.thread_data.auth_user:
                return
            auth_user = self.thread_data.auth_user
        else:
            if not self._auth_user:
                return
            auth_user = self._auth_user
        if self.auth_object_checked("auth_user"):
            return auth_user
        self.auth_object_checked("auth_user", checked=True)
        result = backend.search(object_type="user",
                                attribute="uuid",
                                value=auth_user.uuid,
                                return_attributes=['last_modified'])
        last_modified = result[0]
        if auth_user.last_modified == last_modified:
            return auth_user
        result = backend.search(object_type="user",
                                attribute="uuid",
                                value=auth_user.uuid,
                                return_type="instance")
        auth_user = result[0]
        if self.proc_mode == "threading":
            self.thread_data.auth_user = auth_user
        else:
            self._auth_user = auth_user
        return auth_user

    @auth_user.setter
    def auth_user(self, auth_user):
        if self.proc_mode == "threading":
            self.thread_data.auth_user = auth_user
            self.thread_data._auth_user_checked = False
        else:
            self._auth_user = auth_user
            self._auth_user_checked = False

    @property
    def auth_token(self):
        from otpme.lib import backend
        if self.proc_mode == "threading":
            if not hasattr(self.thread_data, "auth_token"):
                self.thread_data.auth_token = None
            if not self.thread_data.auth_token:
                return
            auth_token = self.thread_data.auth_token
        else:
            if not self._auth_token:
                return
            auth_token = self._auth_token
        # Looked at once per request, see auth_object_checked().
        if self.auth_object_checked("auth_token"):
            return auth_token
        self.auth_object_checked("auth_token", checked=True)
        result = backend.search(object_type="token",
                                attribute="uuid",
                                value=auth_token.uuid,
                                return_attributes=['last_modified'])
        # Without result we may be called while auth token is replaces.
        if not result:
            return auth_token
        last_modified = result[0]
        if auth_token.last_modified == last_modified:
            return auth_token

        result = backend.search(object_type="token",
                                attribute="uuid",
                                value=auth_token.uuid,
                                return_type="instance")
        auth_token = result[0]
        if self.proc_mode == "threading":
            self.thread_data.auth_token = auth_token
        else:
            self._auth_token = auth_token
        return auth_token

    @auth_token.setter
    def auth_token(self, auth_token):
        if self.proc_mode == "threading":
            self.thread_data.auth_token = auth_token
            self.thread_data._auth_token_checked = False
        else:
            self._auth_token = auth_token
            self._auth_token_checked = False

    @property
    def auth_type(self):
        """ How the user of this request authenticated (e.g. "sotp"). """
        if self.proc_mode == "threading":
            return getattr(self.thread_data, "auth_type", None)
        return self._auth_type

    @auth_type.setter
    def auth_type(self, auth_type):
        if self.proc_mode == "threading":
            self.thread_data.auth_type = auth_type
        else:
            self._auth_type = auth_type

    @property
    def auth_session(self):
        """ Session UUID the user of this request authenticated with. """
        if self.proc_mode == "threading":
            return getattr(self.thread_data, "auth_session", None)
        return self._auth_session

    @auth_session.setter
    def auth_session(self, auth_session):
        if self.proc_mode == "threading":
            self.thread_data.auth_session = auth_session
        else:
            self._auth_session = auth_session

    @property
    def auth_session_id(self):
        """ session_id of the session in auth_session. Logged in the
        audit log instead of the UUID. """
        if self.proc_mode == "threading":
            return getattr(self.thread_data, "auth_session_id", None)
        return self._auth_session_id

    @auth_session_id.setter
    def auth_session_id(self, auth_session_id):
        if self.proc_mode == "threading":
            self.thread_data.auth_session_id = auth_session_id
        else:
            self._auth_session_id = auth_session_id

    @property
    def socket_auth(self):
        """ Whether this request authenticated over our local socket.

        The one of these three that decides something rather than
        describing it: the auth-on-action policy reads it to tell
        whether an action still needs an authentication of its own.
        Another request's answer to that question is not ours.
        """
        if self.proc_mode == "threading":
            return getattr(self.thread_data, "socket_auth", False)
        return self._socket_auth

    @socket_auth.setter
    def socket_auth(self, socket_auth):
        if self.proc_mode == "threading":
            self.thread_data.socket_auth = socket_auth
        else:
            self._socket_auth = socket_auth

    def get_login_user(self):
        """ Get login user. """
        from otpme.lib import stuff
        # Else use already logged in user from agent.
        try:
            agent_user = stuff.get_agent_user()
        except Exception:
            agent_user = None
        return agent_user

    def get_user_locks_dir(self, username):
        user_locks_dir = f"{self.tmp_dir}/otpme-{username}/locks/"
        return user_locks_dir

    def get_user_signers_dir(self, username):
        user_config_dir = self.get_user_conf_dir(username)
        user_signers_dir = f"{user_config_dir}/signers/"
        return user_signers_dir

    def get_user_conf_dir(self, username=None):
        """ Get path to users config dir. """
        # Get users home dir path
        if username:
            user_home = os.path.expanduser(f"~{username}")
        else:
            user_home = os.path.expanduser("~")
        # Users OTPme config dir
        conf_dir = f"{user_home}/.otpme"
        return conf_dir

    def get_user_conf_file(self, username=None):
        """ Get path to users OTPme config file. """
        conf_dir = self.get_user_conf_dir(username)
        conf_file = os.path.join(conf_dir, "otpme.conf")
        return conf_file

    def get_user_env_dir(self, username=None):
        """ Get path to otpme-pinentry autoconfirm file. """
        if username is None:
            username = self.login_user
        user_env_dir = f"{self.env_dir}/{username}"
        return user_env_dir

    def get_pinentry_message_file(self, username=None):
        """ Get path to otpme-pinentry message file. """
        if username is None:
            username = self.login_user
        user_env_dir = self.get_user_env_dir(username)
        message_file = f"{user_env_dir}/.pinentry_messages"
        return message_file

    def get_pinentry_autoconfirm_file(self, username=None):
        """ Get path to otpme-pinentry autoconfirm file. """
        if username is None:
            username = self.login_user
        user_env_dir = self.get_user_env_dir(username)
        autoconfirm_file = f"{user_env_dir}/.pinentry_autoconfirm"
        return autoconfirm_file

    def ensure_user_conf_file(self, username=None):
        """ Create OTPme config file in users home directory. """
        from otpme.lib import filetools
        if not username:
            username = self.system_user()
        conf_dir = self.get_user_conf_dir(username)
        conf_file = self.get_user_conf_file(username)
        _signers_dir = os.path.join(conf_dir, "signers")
        if not os.path.exists(conf_dir):
            log_msg = _("Creating directory: {conf_dir}", log=True)[1]
            log_msg = log_msg.format(conf_dir=conf_dir)
            self.logger.debug(log_msg)
            os.mkdir(conf_dir)
        if not os.path.exists(conf_file):
            log_msg = _("Creating config file: {conf_file}", log=True)[1]
            log_msg = log_msg.format(conf_file=conf_file)
            self.logger.debug(log_msg)
            fd = open(conf_file, "w")
            fd.write('#AUTO_SIGN="True"\n')
            fd.write('#USE_PAGER="auto"\n')
            fd.close()
        if not os.path.exists(_signers_dir):
            log_msg = _("Creating directory: {_signers_dir}", log=True)[1]
            log_msg = log_msg.format(_signers_dir=_signers_dir)
            self.logger.debug(log_msg)
            os.mkdir(_signers_dir)
        directories = {
                conf_dir : 0o700,
                _signers_dir : 0o700,
                }
        files = {
                conf_file : 0o600,
                }
        filetools.ensure_fs_permissions(directories=directories,
                                        files=files,
                                        user=username, group=True)

    def read_user_conf_file(self, user_conf_file, quiet=False):
        """ Read user config file. """
        from otpme.lib import stuff

        if not os.path.exists(user_conf_file):
            return {}

        try:
            # Open config file for reading.
            fd = open(user_conf_file, 'r')
        except (OSError, IOError) as error:
            msg = _("Error reading config file: {error}")
            msg = msg.format(error=error)
            raise Exception(msg) from error

        # Read complete file.
        file_content = fd.read()
        fd.close()

        # Verify config file checksum.
        config_file_md5 = stuff.gen_md5(file_content)
        if config_file_md5 == self.last_user_config_file_checksum:
            return self.user_config

        if not quiet:
            if self.user_config_reload:
                msg, log_msg = _("Reloading config file '{user_conf_file}'.", log=True)
                msg = msg.format(user_conf_file=user_conf_file)
                log_msg = log_msg.format(user_conf_file=user_conf_file)
            else:
                msg, log_msg = _("Loading config file: {user_conf_file}", log=True)
                msg = msg.format(user_conf_file=user_conf_file)
                log_msg = log_msg.format(user_conf_file=user_conf_file)
            if self.logger:
                self.logger.debug(log_msg)
            else:
                message(msg)

        self.last_user_config_file_checksum = config_file_md5

        self.user_config = stuff.conf_to_dict(file_content,
                                            file_name=user_conf_file)
        # Make user config includes only allowed parameters.
        for x in dict(self.user_config):
            if x in self.user_configfile_params:
                continue
            msg = _("Unknown config file parameter: {user_conf_file}: {x}")
            msg = msg.format(user_conf_file=user_conf_file, x=x)
            error_message(msg)
            self.user_config.pop(x)
        return self.user_config

    def create_paths(self):
        """
        Make sure needed directories and files
        exists with the correct permissions.
        """
        # FIXME: add register_path!
        from otpme.lib import filetools
        files = {
                    self.uuid_file : 0o664,
                    }

        files_create = {
                    self.realm_data_file_path   : 0o664,
                    self.sync_status_file_path  : 0o664,
                    }

        directories = {
                    # Data dir contains OTPme data (e.g. index).
                    self.data_dir : 0o770,
                    # Spool dir contains pinned host key and must be world readable.
                    self.spool_dir : 0o775,
                    # Directory to store objects while synchronizing.
                    self.sync_dir : 0o770,
                    # Run dir contains e.g. agent sockets and thus
                    # needs to be world readable.
                    self.run_dir : 0o775,
                    # Contains log files
                    self.log_dir : 0o750,
                    self.cache_dir : 0o775,
                    # Audit log spool dir.
                    self.audit_log_spool_dir : 0o770,
                    # We write offline tokens to offline dir and thus we need
                    # it world writeable.
                    self.offline_dir : 0o1777,
                    # The offline tokens themselves: the OTPme user and
                    # root only, see OfflineToken.set_user().
                    self.offline_token_dir : 0o700,
                    self.nsscache_dir : 0o775,
                    self.ssh_deploy_dir : 0o750,
                    self.sign_key_cache_dir : 0o775,
                    # Group writeable because the sync runs as the OTPme
                    # user and puts new keys here. Promoting one that
                    # wants to replace a pin is root's, and that is in
                    # the code (host_key_pins.py), not in these bits.
                    self.host_key_pin_dir : 0o775,
                    self.user_key_pin_dir : 0o775,
                    self.nsscache_spool_dir : 0o770,
                    self.nsscache_objects_dir : 0o770,
                    self.authorized_keys_dir : 0o750,
                    self.transaction_dir : 0o770,
                    # pam_otpme creates softlinks to users ssh/gpg-agent sockets
                    # e.g. on screen unlock which runs with user permissions.
                    self.env_dir : 0o1777,
                    # otpme-agent runs with user permissions and writes its pidfile
                    # and sockets to the dirs below.
                    self.pidfile_dir : 0o1777,
                    self.sockets_dir : 0o1777,
                    self.locks_dir : 0o1777,
                    # Directory with signers (users) public keys must be world
                    # readable.
                    self.signers_dir : 0o755,
                    }

        if self.key_command.startswith("file://"):
            key_file = re.sub('^file:/', '', self.key_command)
            files[key_file] = 0o600

        if self.handle_files_dirs:
            # Ensure dirs/files.
            filetools.ensure_fs_permissions(directories=directories,
                                            files=files,
                                            files_create=files_create,
                                            user=self.user,
                                            group=self.group)
        else:
            for x in directories:
                if os.path.exists(x):
                    continue
                msg = (f"No such file or directory: {x}")
                raise OTPmeException(msg)

    def gen_master_key(self, master_pass_salt=None, master_pass=None,
        skip_if_exists=False, force=False, must_match=False):
        """ Generate AES master key from passphrase.

        <must_match>: a key file that is there has to be what the
        password gives, or nothing is written. otpme-tool
        regen_master_key wrote a key out of a mistyped password over the
        right one, and the node could read none of its objects after
        that. """
        if not self.key_command.startswith("file://"):
            msg = _("KEY_COMMAND is not set to a file. Unable to generate AES key.")
            raise OTPmeException(msg)
        from otpme.lib import cli
        from otpme.lib import filetools

        key_file = re.sub('^file:/', '', self.key_command)
        if os.path.exists(key_file):
            if skip_if_exists:
                return
            if not force:
                msg = _("Warning: Key file '{key_file}' exists. Overwrite?: ")
                msg = msg.format(key_file=key_file)
                ask = cli.user_input(msg)
                if str(ask).lower() != "y":
                    return

        message(_("Generating encryption master key..."))
        if not master_pass:
            if master_pass_salt:
                prompt = _("Please give master password: ")
                master_pass = cli.read_pass(prompt=prompt)
            else:
                while True:
                    prompt = _("Please give new master password: ")
                    master_pass1 = cli.read_pass(prompt=prompt)
                    prompt = _("Please repeat master password: ")
                    master_pass2 = cli.read_pass(prompt=prompt)
                    if master_pass1 != master_pass2:
                        msg = _("Passwords do not match. Please try again.")
                        error_message(msg)
                    else:
                        master_pass = master_pass1
                        break
        # Get master key and salt.
        x = self.disk_encryption_mod.derive_key(secret=master_pass,
                                        salt=master_pass_salt,
                                        hash_type=self.master_key_hash_type)
        if must_match and os.path.exists(key_file):
            fd = open(key_file, "r")
            current_key = fd.read().replace("\n", "")
            fd.close()
            if x['key'] != current_key:
                msg = _("The password does not give the master key in use. Nothing changed.")
                raise OTPmeException(msg)
        self.master_key = x['key']
        master_pass_salt = x['salt']

        # Write master key to file.
        try:
            filetools.create_file(path=key_file,
                                content=self.master_key,
                                user=self.user,
                                group=self.group,
                                mode=0o600)
        except Exception as e:
            msg = _("Error writing master key file: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        # Write master key salt to file.
        try:
            filetools.create_file(path=self.master_pass_salt_file,
                                    content=master_pass_salt,
                                    user=self.user,
                                    group=self.group,
                                    mode=0o600)
        except Exception as e:
            msg = _("Error writing master key salt file: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

    def get_master_key(self):
        """ Get master key from file or script output. """
        master_key = None
        if self.key_command.startswith("file://"):
            key_file = re.sub('^file:/', '', self.key_command)
            if os.path.exists(key_file):
                fd = open(key_file, "r")
                master_key = fd.read().replace("\n", "")
                fd.close()
        else:
            # Try to get master key via script. Split into program and
            # arguments: handed over as one string without a shell, the
            # whole line was looked for as the name of one program. And
            # read as text: the bytes it gave did not take the
            # str.replace() below.
            import shlex
            from subprocess import PIPE
            from subprocess import Popen
            try:
                key_command = shlex.split(self.key_command)
            except ValueError as e:
                msg = _("Invalid KEY_COMMAND: {error}")
                msg = msg.format(error=e)
                raise OTPmeException(msg) from e
            try:
                pipe = Popen(key_command, stdout=PIPE, stderr=PIPE,
                            shell=False, text=True)
            except OSError as e:
                msg = _("Error running KEY_COMMAND: {script_stderr}")
                msg = msg.format(script_stderr=e)
                raise OTPmeException(msg) from e
            # Get script stdout and stderr.
            script_stdout, script_stderr = pipe.communicate()
            # Get script exit code.
            script_returncode = pipe.returncode
            if script_returncode != 0:
                msg = _("Error running KEY_COMMAND: {script_stderr}")
                msg = msg.format(script_stderr=script_stderr.strip())
                raise OTPmeException(msg)
            master_key = script_stdout.replace("\n", "")
            if not master_key:
                msg = _("KEY_COMMAND gave no key.")
                raise OTPmeException(msg)
        return master_key

    def set_password_salt(self, salt=None):
        """ Set/Generate salt used when hashing passwords. """
        from otpme.lib import stuff
        from otpme.lib import filetools
        if not salt:
            if os.path.exists(self.password_hash_salt_file):
                return
            # Generate realm uniq password hash salt.
            message(_("Generating password salt..."))
            salt = stuff.gen_secret(32)
        # Write master salt to file.
        try:
            filetools.create_file(path=self.password_hash_salt_file,
                                    content=salt,
                                    user=self.user,
                                    group=self.group,
                                    mode=0o644)
        except Exception as e:
            msg = _("Error writing salt file: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

    def get_password_salt(self):
        """ Get password salt from file. """
        salt = None
        if os.path.exists(self.password_hash_salt_file):
            fd = open(self.password_hash_salt_file, "r")
            salt = fd.read().replace("\n", "")
            fd.close()

        return salt

    def set_auth_cache_key(self, key=None):
        """ Persist (or generate) the node-local HMAC key used to protect
        the otpme-auth-cache values in Redis/Memcached. Without this key
        the cache stored unsalted MD4 hashes -- anyone able to read the
        cache (uid otpme) got an offline-crackable hash file for every
        recently-authenticated user. With this key, an attacker who only
        sees the cache (e.g. from a backup of /var/run/otpme/cache or a
        rogue Redis dump) cannot derive the password.

        The key is per-node (not realm-wide / not synced via join):
        each node has its own cache, so each node has its own key. """
        from otpme.lib import filetools
        if key is None:
            if os.path.exists(self.auth_cache_key_file):
                return
            key = os.urandom(32)
        try:
            filetools.create_file(path=self.auth_cache_key_file,
                                    content=key,
                                    user=self.user,
                                    group=self.group,
                                    mode=0o600)
        except Exception as e:
            msg = _("Error writing auth-cache key file: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e

    def get_auth_cache_key(self):
        """ Lazy-load the auth-cache HMAC key, creating it on first use.
        Cached for the lifetime of the process. Returns bytes. """
        if self._auth_cache_key is not None:
            return self._auth_cache_key
        if not os.path.exists(self.auth_cache_key_file):
            self.set_auth_cache_key()
        fd = open(self.auth_cache_key_file, "rb")
        try:
            key = fd.read()
        finally:
            fd.close()
        self._auth_cache_key = key
        return key

    def set_db_pass(self, password=None):
        """ Persist (or generate) the MySQL DB user password. Without
        this file the password used to be hardcoded to config.user
        ("otpme") -- a member of the otpme group could authenticate
        to MySQL by guessing "otpme/otpme" without finding any secret
        in the codebase. Random 32-byte hex token keeps the SQL
        statement injection-safe (no quote/special chars). """
        from otpme.lib import stuff
        from otpme.lib import filetools
        if password is None:
            password = stuff.gen_secret(32)
        try:
            filetools.create_file(path=self.db_pass_file,
                                    content=password,
                                    user=self.user,
                                    group=self.group,
                                    mode=0o640)
        except Exception as e:
            msg = _("Error writing DB password file: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        self._db_pass = password

    def get_db_pass(self):
        """ Return the MySQL DB user password from db_pass_file. The
        file is created by init_db() / set_db_pass() and must exist
        before the DB engine can be built. Legacy installs that
        predate the file need to re-run `otpme-tool index init` or
        place a value at the path manually. """
        if self._db_pass is not None:
            return self._db_pass
        if not os.path.exists(self.db_pass_file):
            msg = _("DB password file missing: {f}. Re-run `otpme-tool index init` or create the file manually (mode 0640, owner {u}:{g}).")
            msg = msg.format(f=self.db_pass_file,
                             u=self.user,
                             g=self.group)
            raise OTPmeException(msg)
        fd = open(self.db_pass_file, "r")
        try:
            password = fd.read().replace("\n", "")
        finally:
            fd.close()
        self._db_pass = password
        return password

    def get_agent_socket(self, user=None):
        """ Get path to agent socket. """
        if user:
            agent_user = user
        else:
            agent_user = self.system_user()
        socket_uri = f"socket://{self.sockets_dir}/otpme-agent-{agent_user}"
        return socket_uri

    def get_agent_pidfile(self, user=None):
        """ Get path to agent pidfile. """
        if user:
            agent_user = user
        else:
            agent_user = self.system_user()
        pidfile_name = f"otpme-agent-{agent_user}.pid"
        pidfile = os.path.join(self.pidfile_dir, pidfile_name)
        return pidfile

    def check_modules(self):
        """ Check if all required modules are installed. """
        try:
            import colorlog
        except Exception as e:
            msg = _("Failed to load module 'colorlog': {e}")
            msg = msg.format(e=e)
            raise Exception(msg) from e
        del(colorlog)

    def verify(self):
        """ Check OTPme config. """
        # Else every write of an object fails, see filetools.
        compression = self.object_json_compression
        if compression and compression not in self.supported_file_compression_types:
            valid = ", ".join(self.supported_file_compression_types)
            msg = _("Invalid OBJECT_JSON_COMPRESSION: {value}: must be one of {valid}")
            msg = msg.format(value=compression, valid=valid)
            raise OTPmeException(msg)

        for x in self.object_types:
            if x in self.cache_objects:
                continue
            msg = _("Missing cache size for object type: {x}")
            msg = msg.format(x=x)
            raise OTPmeException(msg)

        return True

    def preread_dirs(self):
        """ Take the base directories from the config file before the
        modules that build paths from them are imported, see load().
        Whatever goes wrong here read() runs into again and says so. """
        from otpme.lib import stuff
        try:
            fd = open(self.config_file, 'r')
            file_content = fd.read()
            fd.close()
        except (OSError, IOError):
            return
        try:
            dirs = stuff.conf_to_dict(file_content,
                                    parameters=PREREAD_DIR_PARAMETERS)
        except Exception:
            return
        for parameter in PREREAD_DIR_PARAMETERS:
            value = dirs.get(parameter)
            if not value:
                continue
            setattr(self, self.configfile_var_map[parameter], value)

    def read(self, quiet=False):
        """ Read config file. """
        from otpme.lib import stuff
        if not os.path.exists(self.config_file):
            msg = _("Missing config file: {config_file}")
            msg = msg.format(config_file=self.config_file)
            error_message(msg)
            sys.exit(1)
        try:
            # Open config file for reading.
            fd = open(self.config_file, 'r')
        except (OSError, IOError) as error:
            msg = _("Error reading config file: {error}")
            msg = msg.format(error=error)
            raise Exception(msg) from error

        if not quiet:
            if self.config_reload:
                msg, log_msg = _("Reloading config file '{config_file}'.", log=True)
                msg = msg.format(config_file=self.config_file)
                log_msg = log_msg.format(config_file=self.config_file)
            else:
                msg, log_msg = _("Loading config file '{config_file}'.", log=True)
                msg = msg.format(config_file=self.config_file)
                log_msg = log_msg.format(config_file=self.config_file)
            if self.logger:
                self.logger.debug(log_msg)
            else:
                message(msg)

        # Read complete file.
        file_content = fd.read()
        fd.close()

        # Verify config file checksum.
        config_file_md5 = stuff.gen_md5(file_content)
        if config_file_md5 == self.last_config_file_checksum:
            return self.main_config

        self.last_config_file_checksum = str(config_file_md5)

        # Convert config file content to object config (dict).
        main_config = stuff.conf_to_dict(file_content,
                                        file_name=self.config_file)
        return main_config

    def set_realm(self, name, uuid):
        """ Set our realm. """
        self.realm = name
        self.realm_uuid = uuid

    def set_site(self, name, uuid, address, auth_fqdn=None, mgmt_fqdn=None, sso_fqdn=None):
        """ Set our site. """
        self.site = name
        self.site_uuid = uuid
        self.site_address = address
        self.site_auth_fqdn = auth_fqdn
        self.site_mgmt_fqdn = mgmt_fqdn
        self.site_sso_fqdn = sso_fqdn

    @property
    def node_vote(self):
        from otpme.lib import multiprocessing
        try:
            node_vote = multiprocessing.get_dict(name="node_vote")['node_vote']
        except KeyError:
            node_vote = 0
        return node_vote

    @node_vote.setter
    def node_vote(self, new_vote):
        from otpme.lib import multiprocessing
        multiprocessing.get_dict(name="node_vote")['node_vote'] = new_vote

    def get_master_node(self):
        from otpme.lib import multiprocessing
        try:
            master_node = multiprocessing.get_dict(name="master_node")['master']
        except KeyError:
            master_node = None
        return master_node

    @property
    def master_node(self):
        master_node = self.get_master_node()
        if not master_node:
            return None
        try:
            this_node = self.host_data['name']
        except Exception:
            return False
        if this_node == master_node:
            return True
        return False

    @property
    def realm_master(self):
        from otpme.lib import backend
        from otpme.lib.classes.realm import Realm
        # Check if realm exists, set realm and realm master.
        _realm = Realm(name=self.realm)
        if not _realm.exists():
            msg = _("Unknown realm: {realm}")
            msg = msg.format(realm=self.realm)
            raise OTPmeException(msg)
        realm_master = backend.get_object(object_type="site",
                                        uuid=_realm.master)
        if not realm_master:
            return
        return realm_master.name

    @property
    def realm_master_uuid(self):
        """ The UUID of the master site of the realm.

        Read from the stored config of the realm and the index, without
        loading the realm or the site. It is asked while they are being
        loaded: the checksum of an object brought up to a newer version
        on load is built anew when the cache takes it, and that asks
        ObjectConfig.is_authoritative(), which asks this for a realm and
        a site. Loaded here, the realm (or the site) that was not in the
        cache yet was loaded again, and so on until the recursion limit.
        """
        from otpme.lib import oid
        from otpme.lib import backend
        if not self.realm:
            return
        realm_oid = oid.get(object_type="realm", name=self.realm)
        try:
            realm_config = backend.read_config(realm_oid)
        except Exception:
            return
        if not realm_config:
            return
        try:
            master_uuid = realm_config['MASTER']
        except KeyError:
            return
        if not master_uuid:
            return
        result = backend.search(object_type="site",
                                attribute="uuid",
                                value=master_uuid,
                                return_type="uuid")
        if not result:
            return
        return master_uuid

    @property
    def realm_master_address(self):
        from otpme.lib import backend
        from otpme.lib.classes.realm import Realm
        # Check if realm exists, set realm and realm master.
        _realm = Realm(name=self.realm)
        if not _realm.exists():
            msg = _("Unknown realm: {realm}")
            msg = msg.format(realm=self.realm)
            raise OTPmeException(msg)
        realm_master = backend.get_object(object_type="site",
                                        uuid=_realm.master)
        if not realm_master:
            return
        return realm_master.address

    @property
    def realm_master_node(self):
        if not self.uuid:
            return
        if not self.site_uuid:
            return
        if not self.realm_master_uuid:
            return
        if self.site_uuid == self.realm_master_uuid:
            if self.master_node:
                return True
        return False

    @property
    def realm_ca_path(self):
        # Set realm CA path.
        if not self.realm or not self.site:
            return
        cas_unit = self.get_default_unit("ca")
        realm_ca_path = os.path.join("/",
                                    self.realm,
                                    self.site,
                                    cas_unit,
                                    self.realm_ca)
        return realm_ca_path

    @property
    def site_ca_path(self):
        # Set realm CA path.
        if not self.realm or not self.site:
            return
        cas_unit = self.get_default_unit("ca")
        realm_ca_path = os.path.join("/",
                                    self.realm,
                                    self.site,
                                    cas_unit,
                                    self.site_ca)
        return realm_ca_path

    @property
    def logger(self):
        if not self._logger:
            self.setup_logger()
        return self._logger

    def get_pam_log_target(self):
        """ The first of PAM_USE_LOGFILE, PAM_USE_SYSLOG and PAM_USE_SYSTEMD
        that is set, as (logfile, syslog, systemd). """
        if self.pam_use_logfile:
            # A screen unlock runs pam_otpme as the user, who can not
            # write the log file. ensure_logfile() would raise, before
            # pam_otpme.py catches anything, and the unlock failed.
            logfile = self.pam_logfile
            if os.path.exists(logfile):
                writable = os.access(logfile, os.W_OK)
            else:
                writable = os.access(os.path.dirname(logfile), os.W_OK)
            if writable:
                return logfile, False, False
        if self.pam_use_syslog:
            return None, True, False
        if self.pam_use_systemd:
            return None, False, True
        return None, False, False

    def setup_logger(self, banner=None, existing_logger=None,
        log_file=False, logger_syslog=False, logger_systemd=False,
        timestamps=None, pid=None, logger_color_logs=None, **kwargs):
        """ Configure logger. """
        from otpme.lib import log
        logger_logfile = log_file
        logger_loglevel = self.loglevel
        if logger_color_logs is None:
            logger_color_logs = self.color_logs

        # By default we want get_logger() to use the log name as banner.
        if banner is None:
            banner = True

        # Set timestamps to True if it was not explicitly set and debug timestamps
        # are enabled.
        if timestamps is None:
            if self.debug_level("debug_timestamps") > 0:
                timestamps = True

        if self.debug_enabled:
            from otpme.lib.help import NON_LOGGING_DEBUG_SLOTS
            # One -d (base) says "let me read the log" and leaves the level
            # where it is, which for a daemon in the foreground is what
            # somebody watching it wants. A second one says "everything",
            # and so does any topic: a topic writes its output with
            # logger.debug(), so at a lower level the option would set its
            # slot and show nothing, which looks like it did nothing.
            #
            # The slots that say how to run rather than what to log do not
            # count as topics, see help/__init__.py, which is also where
            # that list lives -- once.
            debug_topics = [x for x in self.debug_levels
                            if x != "base"
                            and x not in NON_LOGGING_DEBUG_SLOTS]
            if self.debug_level("base") > 1 or debug_topics:
                logger_loglevel = "DEBUG"
            # Check if we should log to file or use syslog. If none is set log
            # messages are printed to stdout.
            if self.file_logging and not logger_logfile:
                logger_logfile = self.log_file
            elif self.use_syslog:
                logger_syslog = True
            elif self.use_systemd_log:
                logger_systemd = True
            elif self.tool_name == "pam_otpme":
                logger_logfile, \
                logger_syslog, \
                logger_systemd = self.get_pam_log_target()
        else:
            if self.file_logging and not logger_logfile:
                logger_logfile = self.log_file
            elif self.use_syslog:
                logger_syslog = True
            elif self.use_systemd_log:
                logger_systemd = True
            elif self.tool_name == "pam_otpme":
                logger_logfile, \
                logger_syslog, \
                logger_systemd = self.get_pam_log_target()
                # Without a target the logger would print to stdout, and
                # that is the terminal of a login.
                if not logger_logfile \
                and not logger_syslog \
                and not logger_systemd:
                    logger_logfile = "/dev/null"
            elif self.tool_name == "radius_module":
                logger_logfile = self.radius_mod_logfile
                if timestamps is None:
                    timestamps = True
            elif self.tool_name == "otpme-mount":
                #logger_syslog = True
                logger_systemd = True
                #logger_logfile = "/tmp/mount.log"
            elif not self.file_logging:
                # If we are not in debug mode and logging is not enabled throw away
                # log messages.
                logger_logfile = "/dev/null"

        # Before the config file is read the path is the default, which
        # may not be there (RADIUS_MOD_LOGFILE was given in the file) and
        # failed the start. load() builds the logger again after it, and
        # until then what goes to a file goes nowhere.
        self._logger_from_defaults = self._before_config_file
        if self._before_config_file and logger_logfile:
            logger_logfile = "/dev/null"

        self._logger = log.get_logger(log_name=self.log_name, pid=pid, banner=banner,
                                logfile=logger_logfile, syslog=logger_syslog,
                                systemd=logger_systemd, level=logger_loglevel,
                                color_logs=logger_color_logs, timestamps=timestamps,
                                logger=existing_logger, **kwargs)
        return self._logger

    def get_extensions(self):
        """ Return list with all installed OTPme extensions. """
        extensions = []
        for i in os.listdir(self.extensions_dir):
            ext_dir = os.path.join(self.extensions_dir, i)
            ext_file = os.path.join(ext_dir, f"{i}.py")
            if os.path.isfile(ext_file):
                extensions.append(i)
        return extensions

    def get_realm_data(self):
        """ Get realm data from cache file. """
        import json
        from otpme.lib import filetools
        try:
            realm_data = filetools.read_file(path=self.realm_data_file_path)
        except Exception as e:
            msg = _("Unable to read realm data file: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        try:
            realm_data = json.loads(realm_data)
        except Exception as e:
            msg = _("Failed to decode realm data: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        return realm_data

    def update_realm_data(self):
        """ Update realm data cache file. """
        import json
        from otpme.lib import filetools
        realm_data = {
                    'realm'         : self.realm,
                    'realm_uuid'    : self.realm_uuid,
                    'site'          : self.site,
                    'site_uuid'     : self.site_uuid,
                    'site_address'  : self.site_address,
                    'site_auth_fqdn': self.site_auth_fqdn,
                    'site_mgmt_fqdn': self.site_mgmt_fqdn,
                    'site_sso_fqdn' : self.site_sso_fqdn,
                    }
        realm_data = json.dumps(realm_data, sort_keys=True, indent=4)
        try:
            filetools.create_file(path=self.realm_data_file_path,
                                content=realm_data,
                                user=self.user,
                                group=self.group,
                                mode=0o664)
        except Exception as e:
            msg = _("Unable to save realm data: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e


    def get_sync_status(self, realm, site, sync_type):
        """ Get sync status of this host/node. """
        try:
            x_status = self.sync_status[realm][site][sync_type]['status']
        except Exception:
            x_status = "unknown"
        return x_status

    def update_sync_status(self, realm, site, status, sync_type, progress=0):
        """ Update sync status. """
        import json
        from otpme.lib import locking
        from otpme.lib import filetools
        # Check for valid status.
        if status is True or status is None:
            status = "success"
        if status is False:
            status = "failed"
        valid_status = ['success', 'failed', 'running', 'disabled']
        if status not in valid_status:
            msg = _("Invalid status: {status} [{valid_status_str}]")
            msg = msg.format(status=status, valid_status_str=','.join(valid_status))
            raise OTPmeException(msg)
        # Make sure shared sync status dict is up-to-date.
        try:
            x = dict(self.sync_status[realm])
        except Exception:
            x = {}
        if not site in x:
            x[site] = {}
        if not sync_type in x[site]:
            x[site][sync_type] = {}
        # Get sync type from shared dict.
        x[site][sync_type]['status'] = status
        if status == "success":
            x[site][sync_type]['last_run'] = time.time()
        if status == "running":
            if progress == 0:
                # Set sync start time.
                x[site][sync_type]['last_run'] = time.time()
            x[site][sync_type]['progress'] = progress
        if status == "failed":
            x[site][sync_type]["last_failed"] = time.time()

        # Update sync status.
        self.sync_status[realm] = x

        # Update status file.
        if status in ['success', 'failed', 'disabled']:
            # Get lock.
            lock_id = "update_sync_status"
            lock = locking.acquire_lock(lock_type=self.SYNC_STATUS_LOCK_TYPE,
                                                        lock_id=lock_id)
            status_json_string = self.sync_status.copy()
            status_json_string = json.dumps(status_json_string,
                                            sort_keys=True,
                                            indent=4)
            try:
                filetools.create_file(path=self.sync_status_file_path,
                                    content=status_json_string,
                                    user=self.user,
                                    group=self.group,
                                    mode=0o660)
            except Exception as e:
                msg = _("Unable to save sync status: {e}")
                msg = msg.format(e=e)
                raise OTPmeException(msg) from e
            finally:
                lock.release_lock()

    def load_sync_status(self):
        """ Load sync status from file. """
        import json
        from otpme.lib import locking
        from otpme.lib import filetools
        lock_id = "update_sync_status"
        lock = locking.acquire_lock(lock_type=self.SYNC_STATUS_LOCK_TYPE,
                                lock_id=lock_id, write=False)
        try:
            status_json_string = filetools.read_file(self.sync_status_file_path)
        except Exception as e:
            msg = _("Unable to load sync status: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        finally:
            lock.release_lock()
        if not status_json_string:
            return
        try:
            x_status = json.loads(status_json_string)
        except Exception as e:
            msg = _("Unable to decode sync status: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        for realm in x_status:
            x = x_status[realm]
            self.sync_status[realm] = x

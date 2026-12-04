# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
#import re
import sys
import signal
from functools import lru_cache
from contextlib import contextmanager


@lru_cache(maxsize=256)
def cached_getpwnam(name):
    """ Process-local cache around pwd.getpwnam. Avoids repeated nss lookups
    when writing many files owned by the same user (common in the hot path
    of session writes). """
    import pwd
    return pwd.getpwnam(name)


@lru_cache(maxsize=256)
def cached_getgrnam(name):
    """ Process-local cache around grp.getgrnam. See cached_getpwnam. """
    import grp
    return grp.getgrnam(name)


@lru_cache(maxsize=256)
def cached_getpwuid(uid):
    """ Process-local cache around pwd.getpwuid. """
    import pwd
    return pwd.getpwuid(uid)

try:
    import simdjson as json
except Exception:
    try:
        import ujson as json
    except Exception:
        import json

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

# FIXME: any problems with re2?
from otpme.lib import re
from otpme.lib.encoding.base import encode
from otpme.lib.encoding.base import decode
from otpme.lib.compression.base import compress
from otpme.lib.compression.base import decompress
from otpme.lib.compression.base import get_compression_type

from otpme.lib.exceptions import *

@contextmanager
def _timeout(timeout):
    # https://stackoverflow.com/questions/5255220/fcntl-flock-how-to-implement-a-timeout
    def timeout_handler(signum, frame):
        msg = _("Timeout reached.")
        raise TimeoutReached(msg)
    original_handler = signal.signal(signal.SIGALRM, timeout_handler)
    try:
        #signal.alarm(timeout)
        signal.setitimer(signal.ITIMER_REAL, timeout)
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, original_handler)

def start_with_timeout(function, timeout=3):
    # https://stackoverflow.com/questions/5255220/fcntl-flock-how-to-implement-a-timeout
    with _timeout(timeout):
        return function()

def start_with_timeout_thread(function, timeout=3):
    """ Thread-safe alternative to start_with_timeout. """
    import threading
    result = []
    exception = []
    def wrapper():
        try:
            result.append(function())
        except Exception as e:
            exception.append(e)
    t = threading.Thread(target=wrapper, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        msg = _("Timeout reached.")
        raise TimeoutReached(msg)
    if exception:
        raise exception[0]
    return result[0]

def parse_peer_cert(peer_cert):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    cert = x509.load_der_x509_certificate(peer_cert)
    cert_cn = cert.subject.rfc4514_string()
    cert_pem = cert.public_bytes(encoding=serialization.Encoding.PEM)
    for x in cert_cn.split(","):
        if not x.startswith("CN="):
            continue
        cert_cn = x.split("=")[1]
        break
    cert_issuer = cert.issuer.rfc4514_string()
    for x in cert_issuer.split(","):
        if not x.startswith("CN="):
            continue
        cert_issuer = x.split("=")[1]
        break
    cert_serial_number = cert.serial_number
    peer_cert = {
                'cn'            : cert_cn,
                'pem'           : cert_pem,
                'issuer'        : cert_issuer,
                'serial_number' : cert_serial_number,
                }
    return peer_cert

def get_dict_size(obj, seen=None):
    """ Get recursive dict size. """
    if seen is None:
        seen = set()
    obj_id = id(obj)
    if obj_id in seen:
        return 0
    seen.add(obj_id)
    size = sys.getsizeof(obj)
    if isinstance(obj, dict):
        size += sum(get_dict_size(v, seen) for v in obj.values())
        size += sum(get_dict_size(k, seen) for k in obj.keys())
    elif isinstance(obj, (list, tuple, set)):
        size += sum(get_dict_size(i, seen) for i in obj)
    return size

def read_pass_from_stdin(timeout=1):
    import select
    rlist = select.select([sys.stdin], [], [], timeout)[0]
    if not rlist:
        msg = _("Timeout reading password from stdin.")
        raise OTPmeException(msg)
    password = sys.stdin.readline().replace("\n", "")
    if not password:
        msg = _("Got empty password.")
        raise OTPmeException(msg)
    return  password

def get_newest_object():
    from otpme.lib import config
    from otpme.lib import backend
    object_types = config.tree_object_types
    return_attributes = ['full_oid', 'last_modified']
    newest_date = 0
    newest_object_data = {}
    for object_type in object_types:
        result = backend.search(object_type=object_type,
                                attribute="uuid",
                                value="*",
                                order_by="last_modified",
                                return_attributes=return_attributes,
                                reverse_order=True,
                                max_results=1,
                                realm=config.realm,
                                site=config.site)
        for x in result:
            x_last_modified = result[x]['last_modified'][0]
            x_full_oid = result[x]['full_oid']
            if x_last_modified < newest_date:
                continue
            newest_date = x_last_modified
            newest_object_data = {
                                'full_oid'      : x_full_oid,
                                'last_modified' : x_last_modified,
                                }
    return newest_object_data

def otpme_reachable(timeout=2):
    import socket
    from otpme.lib import config
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((config.site_auth_fqdn, int(config.default_ports['authd'])))
        s.close()
        return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False

def network_up(timeout=2):
    import subprocess
    result = subprocess.run(["ip", "route", "show", "default"],
                            capture_output=True, text=True)
    if not result.stdout.strip():
        return False
    gw = result.stdout.split()[2]
    iface = result.stdout.split()[4]
    result = subprocess.run(["ping", "-I", iface, "-c", "1", "-W", str(timeout), gw], capture_output=True)
    return result.returncode == 0

def get_link_status(connection="dot1x-lan"):
    """Check if the interface of a NM connection has link."""
    import subprocess
    # Get interface name from connection
    result = subprocess.run(
        ["nmcli", "-t", "-f", "connection.interface-name",
         "connection", "show", connection],
        capture_output=True, text=True)
    if result.returncode != 0:
        return False
    iface = result.stdout.strip().split(":")[-1]
    if not iface:
        return False
    # Check carrier on interface
    result = subprocess.run(
        ["nmcli", "-t", "-f", "WIRED-PROPERTIES.CARRIER",
         "device", "show", iface],
        capture_output=True, text=True)
    if result.returncode != 0:
        return False
    link_status = result.stdout.strip().split(":")[-1] == "on"
    return link_status

def normalize_mac(s):
    """ The MAC address s in lower case with ":", None if it is none.

    Switches send the MAC address at MAB in different forms:
    aa:bb:cc:dd:ee:ff, AA-BB-CC-DD-EE-FF, aabb.ccdd.eeff or
    aabbccddeeff. A MAC address is stored, looked up and compared in
    this one form.
    """
    import re
    if not isinstance(s, str):
        return None
    value = s.strip().lower()
    hex_pair = "[0-9a-f]{2}"
    if re.fullmatch(rf'{hex_pair}([:-]){hex_pair}(\1{hex_pair}){{4}}', value):
        digits = value.replace(":", "").replace("-", "")
    elif re.fullmatch(r'[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}', value):
        digits = value.replace(".", "")
    elif re.fullmatch(r'[0-9a-f]{12}', value):
        digits = value
    else:
        return None
    return ":".join(digits[i:i+2] for i in range(0, 12, 2))

def is_email(s):
    """ Basic EAI-capable structural check for an e-mail address.
    Catches typos and obviously malformed input; leaves deliverability
    to the mail stack. UTF-8-safe (Umlauts in localpart/domain OK). """
    if not isinstance(s, str):
        return False
    v = s.strip()
    if not v or len(v.encode("utf-8")) > 254:
        return False
    return bool(re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', v))

def split_list(_list, _len):
    """ Split list. """
    list_list = []
    for x in range(0, len(_list), _len):
        x_list = _list[x:x + _len]
        list_list.append(x_list)
    return list_list

def get_progressbar(maxval, title="Progress: "):
    """ Return progressbar instance. """
    from progressbar import Bar, \
                            ETA, \
                            FileTransferSpeed, \
                            Percentage, \
                            ProgressBar, \
                            RotatingMarker
    widgets = [ title,
                Percentage(),
                ' ',
                Bar(marker=RotatingMarker()),
                ' ',
                ETA(),
                ' ',
                FileTransferSpeed()
            ]
    pbar = ProgressBar(widgets=widgets, maxval=maxval).start()

    return pbar

def get_val(argv_val):
    """ Get value from argv or environment variable. """
    # Check if argv value is meant to be a environment
    # variable name (e.g. enclosed in [])
    if argv_val.startswith('['):
        try:
            # Set var name
            var_name = argv_val
            # Remove surrounding '[]' from variable name
            var_name = re.sub(r'^\[', '', var_name)
            var_name = re.sub(r'\]$', '', var_name)
            # Get variable from environment
            var_value = os.environ[var_name]
            # Remove surrounding '"' from variable value
            var_value = re.sub('^"', '', var_value)
            var_value = re.sub('"$', '', var_value)
            return var_value
        except Exception:
            return False
    else:
        return argv_val

def gen_nt_hash(password):
    """
    Generate NT password hash. This is needed to make MSCHAP
    challenge/response verification possible.
    """
    from otpme.lib import mschap
    nt_hash = mschap.nt_password_hash(password)
    nt_hash = encode(nt_hash, "hex")
    return nt_hash

def auth_cache_hmac(password):
    """ HMAC-SHA256 of a password under the node-local auth-cache key.
    Used as the stored value for otpme-auth-cache-* entries in
    Redis/Memcached. Returns raw bytes (32 bytes for SHA-256).

    Replaces an earlier unsalted MD4 (gen_nt_hash) at this exact slot:
    that was offline-crackable for anyone with cache-read access. With
    HMAC keyed on a per-node secret stored under config_dir (0o600),
    cache-leak alone no longer yields password material. """
    import hmac
    import hashlib
    from otpme.lib import config
    key = config.get_auth_cache_key()
    if isinstance(password, str):
        password = password.encode("utf-8")
    return hmac.new(key, password, hashlib.sha256).digest()

def gen_md5(string):
    """ Generate MD5 hash from string. """
    import hashlib
    if isinstance(string, str):
        string = string.encode("utf-8")
    md5sum = hashlib.md5(string).hexdigest()
    return md5sum

def gen_sha256(string):
    """ Generate SHA-256 hash from string. """
    import hashlib
    if isinstance(string, str):
        string = string.encode("utf-8")
    sha256sum = hashlib.sha256(string).hexdigest()
    return sha256sum

def gen_sha512(string):
    """ Generate SHA512 hash from string. """
    import hashlib
    if isinstance(string, str):
        string = string.encode("utf-8")
    sha512sum = hashlib.sha512(string).hexdigest()
    return sha512sum

def gen_pin(pin_len=4):
    """ Generate PIN from length given as arg. """
    import secrets
    pin = ""
    for i in range(0, pin_len):
        number = secrets.randbelow(10)
        pin = f"{pin}{number}"
    return pin

def gen_secret(len=32, encoding="hex"):
    """ Generate secret. """
    import base64
    import codecs
    random_bytes = get_random_bytes(len)
    if encoding:
        if encoding == "hex":
            secret = codecs.encode(random_bytes, "hex")
            secret = secret.decode()
        elif encoding == "base32":
            secret = base64.b32encode(random_bytes)
            secret = secret.decode()
        elif encoding == "base64":
            secret = base64.b64encode(random_bytes)
            secret = secret.decode()
        else:
            msg = _("Unknown encoding: {encoding}")
            msg = msg.format(encoding=encoding)
            raise OTPmeException(msg)
    return secret

def parse_allowed_chars(chars_spec):
    """ Parse an allowed-chars spec with ranges (e.g. '0-9A-Za-z')
        and escapes (e.g. '\\-') into a set of characters. """
    # This function was written by claude code.
    allowed = set()
    i = 0
    while i < len(chars_spec):
        if chars_spec[i] == '\\' and i + 1 < len(chars_spec):
            allowed.add(chars_spec[i + 1])
            i += 2
        elif (i + 2 < len(chars_spec) and chars_spec[i + 1] == '-'):
            for c in range(ord(chars_spec[i]), ord(chars_spec[i + 2]) + 1):
                allowed.add(chr(c))
            i += 3
        else:
            allowed.add(chars_spec[i])
            i += 1
    return allowed

def gen_password(length=16, require_lowercase=True, require_uppercase=True,
    require_number=True, require_special=False, exclude_chars=None, count=1):
    """ Generate a policy-compliant random password using the stdlib
    `secrets` module (cryptographically secure). Each requested category
    is guaranteed to contribute at least one character. """
    import string
    import secrets

    categories = []
    if require_lowercase:
        categories.append(string.ascii_lowercase)
    if require_uppercase:
        categories.append(string.ascii_uppercase)
    if require_number:
        categories.append(string.digits)
    if require_special:
        specials = string.punctuation
        if exclude_chars:
            specials = ''.join(c for c in specials if c not in exclude_chars)
        if specials:
            categories.append(specials)
    if not categories:
        # Fallback: alphanumeric pool.
        categories.append(string.ascii_letters + string.digits)

    pool = ''.join(categories)
    if exclude_chars:
        pool = ''.join(c for c in pool if c not in exclude_chars)
    if length < len(categories):
        msg = _("Password length too short for required character classes.")
        raise OTPmeException(msg)

    def _gen_one():
        chars = [secrets.choice(c) for c in categories]
        chars += [secrets.choice(pool) for _ in range(length - len(chars))]
        secrets.SystemRandom().shuffle(chars)
        return ''.join(chars)

    if count > 1:
        return [_gen_one() for _ in range(count)]
    return _gen_one()

def get_random_bits(xbits):
    """ Get random bits. """
    import secrets
    random_bits = str(secrets.randbits(xbits))
    return random_bits

def get_random_bytes(xbytes):
    """ Get random bytes. """
    random_bytes = os.urandom(xbytes)
    return random_bytes

def gen_uuid():
    """ Generate UUID. """
    import uuid
    new_uuid = str(uuid.uuid4())
    return new_uuid

def is_uuid(uuid):
    """ Check if given string is UUID. """
    from uuid import UUID
    try:
        UUID(uuid, version=4)
    except ValueError:
        return False
    return True

def is_base64(s):
    import base64
    import binascii
    try:
        base64.b64decode(s, validate=True)
        return True
    except binascii.Error:
        return False

def get_one_iter_hash(username, password, quiet=False):
    """ Get (insecure) one iteration password hash. """
    from otpme.lib import otpme_pass
    x_hash = otpme_pass.gen_one_iter_hash(username,
                                        password,
                                        quiet=quiet)
    return x_hash

def copy_object(d):
    """ Deepcopy alternative (faster). """
    #import pickle
    #o = pickle.dumps(d)
    #o = pickle.loads(o)
    o = json.dumps(d)
    o = json.loads(o)
    return o

def get_daemon_socket(daemon, node_name):
    from otpme.lib import config
    from otpme.lib import backend
    result = backend.search(object_type="node",
                            attribute="name",
                            value=node_name,
                            return_type="instance")
    if not result:
        msg = _("Unknown node: {node_name}")
        msg = msg.format(node_name=node_name)
        raise UnknownObject(msg)
    node = result[0]
    from otpme.lib import net
    daemon_port = config.default_ports[daemon]
    daemon_socket = net.format_socket_uri("tcp", node.fqdn, daemon_port)
    return daemon_socket

def order_data_by_deps(order_data):
    deps = {}
    for module in order_data:
        try:
            before = order_data[module]['before']
        except KeyError:
            before = []
        try:
            after = order_data[module]['after']
        except KeyError:
            after = []
        # We can use 'after' as deps for the module.
        if module not in deps:
            deps[module] = []
        deps[module] += after
        # Add emtpy 'after' deps to deps.
        for x in after:
            if x in deps:
                continue
            deps[x] = []
        # Walk through 'before' deps to build deps from it.
        for x in before:
            if x not in deps:
                deps[x] = []
            deps[x].append(module)
    # Function to order modules.
    def order_deps(module, deps, module_order, seen):
        if module in seen:
            msg = _("Circular dependency detected: {module}: {seen}")
            msg = msg.format(module=module, seen=seen)
            raise OTPmeException(msg)
        seen.append(module)
        x_deps = deps[module]
        for x_module in x_deps:
            order_deps(x_module, deps, module_order, seen)
        seen.remove(module)
        # Skip already added modules.
        if module in module_order:
            return
        # Add module to order list.
        module_order.append(module)
    # Actually order the modules.
    seen = []
    module_order = []
    for module in deps:
        order_deps(module, deps, module_order, seen)
    return module_order

## This function was created by ChatGPT.
#def order_data_by_deps(modules: dict):
#    """
#    Resolves dependencies between modules based on `before` and `after` keys.
#
#    :param modules: A dictionary where keys are module names, and values are sub-dictionaries
#                    containing 'before' and 'after' dependencies.
#    :return: A list of modules in the order they should be loaded.
#    :raises ValueError: If a circular dependency is detected.
#    """
#    from collections import deque
#    from collections import defaultdict
#    # Build the graph
#    graph = defaultdict(list)
#    in_degree = defaultdict(int)
#
#    for module, dependencies in modules.items():
#        # Handle 'after' dependencies (current module depends on others)
#        for dep in dependencies.get("after", []):
#            graph[dep].append(module)
#            in_degree[module] += 1
#
#        # Handle 'before' dependencies (others depend on the current module)
#        for dep in dependencies.get("before", []):
#            graph[module].append(dep)
#            in_degree[dep] += 1
#
#        # Ensure the module itself is in the graph
#        if module not in in_degree:
#            in_degree[module] = 0
#
#    # Topological sorting using Kahn's algorithm
#    queue = deque([node for node in in_degree if in_degree[node] == 0])
#    sorted_modules = []
#
#    while queue:
#        current = queue.popleft()
#        sorted_modules.append(current)
#
#        for neighbor in graph[current]:
#            in_degree[neighbor] -= 1
#            if in_degree[neighbor] == 0:
#                queue.append(neighbor)
#
#    # Check for circular dependencies
#    if len(sorted_modules) != len(in_degree):
#        raise ValueError("Circular dependency detected!")
#
#    return sorted_modules

def get_logged_in_users():
    """ Get all logged in users. """
    import psutil
    user_list = []
    # WORKAROUND: psutil.get_users() changed to users() between psutil
    # versions.
    try:
        psutil_method = psutil.users
    except Exception:
        psutil_method = psutil.get_users
    for i in psutil_method():
        if i.name in user_list:
            continue
        user_list.append(i.name)
    return user_list

def get_signal_name(sig_number):
    """ Get signal name by number. """
    import signal
    signal_name = signal.Signals(sig_number).name
    return signal_name

def is_mounted(mount_point):
    """ Check if path is a mount point via /proc/mounts. """
    mount_point = os.path.normpath(os.path.abspath(mount_point))
    with open('/proc/mounts', 'r') as f:
        for line in f:
            fields = line.split()
            if len(fields) >= 2 and os.path.normpath(fields[1]) == mount_point:
                return True
    return False

def unescape_mount_field(field):
    """ A field of /proc/mounts as it was given: the kernel writes a
    space, tab, newline and backslash as \\040, \\011, \\012 and
    \\134. """
    parts = field.split("\\")
    result = [parts[0]]
    for part in parts[1:]:
        code = part[:3]
        if len(code) == 3 and all(x in "01234567" for x in code):
            result.append(chr(int(code, 8)) + part[3:])
        else:
            result.append("\\" + part)
    return "".join(result)

def get_otpme_mounts(mounts_file="/proc/mounts"):
    """ The OTPme shares mounted here, as (share ID, mountpoint), in the
    order the kernel lists them. Those of the agent and those with a
    mountpoint of their own alike: all of them are fuse.otpme with
    OTPmeFS:/<share ID> as their source (see fuse.mount_share()). """
    mounts = []
    with open(mounts_file, "r") as f:
        for line in f:
            fields = line.split()
            if len(fields) < 3:
                continue
            source, mount_point, fs_type = fields[:3]
            if fs_type != "fuse.otpme":
                continue
            if not source.startswith("OTPmeFS:/"):
                continue
            share_id = unescape_mount_field(source[len("OTPmeFS:/"):])
            mount_point = unescape_mount_field(mount_point)
            mounts.append((share_id, mount_point))
    return mounts

def check_pid(pid):
    """ Check if PID is running.

    Uses kill(pid, 0) which is a single cheap syscall. Much faster than
    psutil.Process() which opens multiple /proc files to populate its
    process object — a significant cost when called in hot paths (e.g.
    per-transaction is_active() checks).
    """
    try:
        os.kill(int(pid), 0)
    except (ProcessLookupError, ValueError, TypeError):
        return False
    except PermissionError:
        # PID exists but we cannot signal it — still "running" for our use.
        return True
    return True

def get_pid_by_name(name):
    """ Get PID by process name. """
    import psutil
    pids = []
    for proc in psutil.process_iter():
        # WORKAROUND: proc.name changed from var to method between psutil
        # versions.
        try:
            proc_name = proc.name()
        except Exception:
            proc_name = proc.name
        if proc_name == name:
            pids.append(proc.pid)
    return pids

def get_pid(name=None, user=None):
    """ Get PID by name and/or user. """
    import psutil
    pids = []
    for proc in psutil.process_iter():
        # FIXME: Use try/except to prevent "process no longer exists (pid=...)"
        try:
            if name:
                # WORKAROUND: proc.name changed from var to method between psutil
                # versions.
                try:
                    proc_name = proc.name()
                except Exception:
                    proc_name = proc.name
                if proc_name != name:
                    continue
            if user:
                # WORKAROUND: proc.name changed from var to method between psutil
                # versions.
                try:
                    username = proc.username()
                except Exception:
                    username = proc.username
                if username != user:
                    continue
            pids.append(proc.pid)
        except Exception:
            pass
    return pids

def wait_pid(pid, timeout=10, recursive=False, message_method=None):
    """ Wait for process by PID. """
    import time
    import psutil

    pid_status = False
    try:
        proc = psutil.Process(int(pid))
    except Exception:
        return False

    # WORKAROUND: name method changed between psutil versions.
    try:
        proc_name = proc.name()
    except Exception:
        proc_name = proc.name

    if recursive:
        try:
            children = proc.get_children(recursive=True)
        except Exception:
            children = proc.children(recursive=True)
        children.reverse()
        for child in children:
            child_status = wait_pid(pid=child.pid,
                                recursive=False,
                                timeout=timeout,
                                message_method=message_method)
            if child_status:
                pid_status = True
    count = 0
    wait_msg_sent = 0
    _timeout = timeout * 10
    while True:
        count += 1
        # WORKAROUND: status method changed between psutil versions.
        try:
            status_method = proc.is_alive
        except Exception:
            status_method = proc.is_running
        wait_time = int(count / 100)
        if not status_method():
            if message_method:
                if wait_time > 3:
                    msg = _("PID {proc_pid} ({proc_name}) terminated after {wait_time} seconds.\n")
                    msg = msg.format(proc_pid=proc.pid, proc_name=proc_name, wait_time=wait_time)
                    message_method(msg)
            break
        if count >= _timeout:
            pid_status = True
            break
        if message_method and wait_time > 0:
            msg = "."
            if wait_msg_sent == 0:
                msg = _("Waiting for PID {proc_pid} [{proc_name}] to finish..")
                msg = msg.format(proc_pid=proc.pid, proc_name=proc_name)
                wait_msg_sent = time.time()
            else:
                wait_msg_sent = time.time()
            message_age = time.time() - wait_msg_sent
            if message_age >= 1:
                message_method(msg)
                wait_msg_sent = time.time()
        time.sleep(0.01)
    return pid_status

def kill_pid(pid, signal=15, timeout=None, kill_timeout=None,
    recursive=False, dont_kill_start_pid=False,
    message_method=None, print_messages=False):
    """ Kill process by PID. """
    import time
    import psutil
    try:
        proc = psutil.Process(int(pid))
    except Exception:
        return False

    if proc.status() == "zombie":
        return

    if print_messages:
        if message_method is None:
            def send_msg(msg):
                sys.stdout.write(msg)
                sys.stdout.flush()
            message_method = send_msg

    # WORKAROUND: name method changed between psutil versions.
    try:
        proc_name = proc.name()
    except Exception:
        proc_name = proc.name

    if recursive:
        try:
            children = proc.get_children(recursive=True)
        except Exception:
            children = proc.children(recursive=True)
        children.reverse()
        for child in children:
            # WORKAROUND: name method changed between psutil versions.
            try:
                child_name = child.name()
            except Exception:
                child_name = child.name
            try:
                kill_pid(pid=child.pid,
                        signal=signal,
                        recursive=False,
                        timeout=timeout,
                        kill_timeout=kill_timeout,
                        print_messages=print_messages,
                        message_method=message_method)
            except Exception as e:
                if print_messages:
                    msg = _("Failed to kill child PID {child_pid} ({child_name}): {e}\n")
                    msg = msg.format(child_pid=child.pid, child_name=child_name, e=e)
                    message_method(msg)

    if not dont_kill_start_pid:
        if signal == 15:
            proc.terminate()
        elif signal == 9:
            proc.kill()
        else:
            proc.send_signal(signal)

    # Set kill timeout if given.
    if kill_timeout is not None:
        timeout = kill_timeout

    if timeout is None:
        return True

    if timeout == 0:
        return True

    count = 0
    kill_count = 0
    wait_msg_sent = 0
    _timeout = timeout * 100
    while True:
        count += 1
        # WORKAROUND: status method changed between psutil versions.
        try:
            status_method = proc.is_alive
        except Exception:
            status_method = proc.is_running
        if not status_method():
            if kill_count > 0 and print_messages:
                if wait_msg_sent > 0:
                    message_method("\n")
                msg = _("PID {proc_pid} ({proc_name}) killed by SIGKILL after {timeout} seconds.")
                msg = msg.format(proc_pid=proc.pid, proc_name=proc_name, timeout=timeout)
                message_method(msg)
            break
        if count >= _timeout:
            if kill_timeout is None:
                if print_messages:
                    if wait_msg_sent > 0:
                        message_method("\n")
                    msg = _("PID {proc_pid} ({proc_name}) NOT terminated by signal {signal} after {timeout} seconds.")
                    msg = msg.format(proc_pid=proc.pid, proc_name=proc_name, signal=signal, timeout=timeout)
                    message_method(msg)
                break
            if kill_count >= 30:
                if print_messages:
                    if wait_msg_sent > 0:
                        message_method("\n")
                    msg = _("Unable to kill PID {proc_pid} ({proc_name}) by SIGKILL")
                    msg = msg.format(proc_pid=proc.pid, proc_name=proc_name)
                    message_method(msg)
                break
            try:
                proc.kill()
            except Exception:
                pass
            kill_count += 1
        if print_messages:
            msg = "."
            if wait_msg_sent == 0:
                msg = _("Waiting for PID {proc_pid} ({proc_name}) to finish..")
                msg = msg.format(proc_pid=proc.pid, proc_name=proc_name)
                wait_msg_sent = time.time() - 1
            message_age = time.time() - wait_msg_sent
            if message_age >= 1:
                message_method(msg)
                wait_msg_sent = time.time()
        time.sleep(0.01)
    if wait_msg_sent > 0:
        message_method("\n")
    return True

def kill_proc(name=None, user=None, signal=15, timeout=None):
    """ Kill process that matches the given values. """
    status = False
    for pid in get_pid(name=name, user=user):
        if not kill_pid(pid, signal=signal, timeout=timeout):
            return False
        status = True
    return status

def get_pid_user(pid):
    """ Get user PID is running as. """
    import psutil
    try:
        proc = psutil.Process(int(pid))
        # WORKAROUND: proc.name changed from var to method between psutil
        # versions.
        try:
            proc_username = proc.username()
        except Exception:
            proc_username = proc.username
    except Exception as e:
        proc_username = None
    return proc_username

def get_pid_tty(pid):
    """ Get tty PID is running on. """
    import psutil
    try:
        proc = psutil.Process(int(pid))
        if isinstance(proc.terminal, str):
            proc_tty = proc.terminal
        else:
            proc_tty = proc.terminal()
    except Exception:
        proc_tty = None

    return proc_tty

def get_pid_group(pid):
    """ Get group PID is running as. """
    import psutil
    import grp
    try:
        proc = psutil.Process(int(pid))
    except Exception:
        return None

    # WORKAROUND: proc.name changed from var to method between psutil
    # versions.
    try:
        proc_group = proc.gids()[0]
    except Exception:
        proc_group = proc.gids.real

    proc_group = grp.getgrgid(proc_group)[0]

    return proc_group

def get_pid_name(pid):
    """ Get process name of PID. """
    import psutil
    try:
        proc = psutil.Process(int(pid))
    except Exception:
        return None

    # WORKAROUND: proc.name changed from var to method between psutil
    # versions.
    try:
        proc_name = proc.name()
    except Exception:
        proc_name = proc.name

    return proc_name

def get_pid_parent(pid):
    """ Get parent PID of PID. """
    import psutil
    try:
        proc = psutil.Process(int(pid))
        # WORKAROUND: proc.ppid changed from var to method between psutil
        # versions.
        try:
            return proc.ppid()
        except Exception:
            return proc.ppid
    except Exception:
        return None

def which(filename):
    """ Search environment PATH for given file. """
    try:
        locations = os.environ.get("PATH").split(os.pathsep)
    except Exception:
        locations = []
    for location in locations:
        x = os.path.join(location, filename)
        if os.path.isfile(x):
            return x

def get_free_memory():
    """ Get free system memory. """
    import psutil
    # WORKAROUND: psutil methods changed between versions.
    if hasattr(psutil, "virtual_memory"):
        x = psutil.virtual_memory()
    else:
        x = psutil.phymem_usage()
    free_mem = x[4]
    return free_mem

def deumlaut(s):
    """
    Replaces umlauts with fake-umlauts.
    """
    s = s.replace('\xdf', 'ss')
    s = s.replace('\xfc', 'ue')
    s = s.replace('\xdc', 'Ue')
    s = s.replace('\xf6', 'oe')
    s = s.replace('\xd6', 'Oe')
    s = s.replace('\xe4', 'ae')
    s = s.replace('\xc4', 'Ae')
    return s

def args_to_hash(arguments, ignore_args=None,
    ignore_classes=None, class_key_attributes=None):
    """ Create key from args. """
    if ignore_args is None:
        ignore_args = []
    if ignore_classes is None:
        ignore_classes = []
    if class_key_attributes is None:
        class_key_attributes = {}
    fargs = arguments['args']
    fkwargs = arguments['kwargs']
    key = []
    for x_val in fargs:
        if isinstance(x_val, int):
            x_str = str(x_val)
        elif isinstance(x_val, float):
            x_str = str(x_val)
        elif isinstance(x_val, str):
            x_str = x_val
        elif isinstance(x_val, list):
            x_str = json.dumps(sorted(x_val))
        elif isinstance(x_val, dict):
            x_str = json.dumps(x_val, sort_keys=True)
        elif isinstance(x_val, bool):
            x_str = str(x_val)
        elif x_val is None:
            x_str = str(x_val)
        else:
            valid_class = False
            for x in x_val.__class__.__mro__:
                if x.__name__ in ignore_classes:
                    valid_class = True
                    break
                if x.__name__ in class_key_attributes:
                    valid_class = True
                    key_attr = class_key_attributes[x.__name__]
                    x_str = getattr(x_val, key_attr)
                    break
            if not valid_class:
                msg = _("Cannot convert argument to string: {x_val} ({class_name})")
                msg = msg.format(x_val=x_val, class_name=x_val.__class__.__name__)
                raise OTPmeException(msg)
            x_str = str(x_val)
        key.append(x_str)

    for x_key in fkwargs:
        if x_key in ignore_args:
            continue
        x_val = fkwargs[x_key]
        if isinstance(x_val, int):
            x_str = x_val
        elif isinstance(x_val, float):
            x_str = x_val
        elif isinstance(x_val, str):
            x_str = x_val
        elif isinstance(x_val, list):
            x_str = json.dumps(x_val)
        elif isinstance(x_val, dict):
            x_str = json.dumps(x_val, sort_keys=True)
        elif isinstance(x_val, bool):
            x_str = x_val
        elif x_val is None:
            x_str = x_val
        else:
            valid_class = False
            for x in x_val.__class__.__mro__:
                if x.__name__ in ignore_classes:
                    valid_class = True
                    break
                if x.__name__ in class_key_attributes:
                    valid_class = True
                    key_attr = class_key_attributes[x.__name__]
                    x_str = getattr(x_val, key_attr)
                    break
            if not valid_class:
                msg = _("Cannot convert argument {x_key} to string: {x_val} ({class_name})")
                msg = msg.format(x_key=x_key, x_val=x_val, class_name=x_val.__class__.__name__)
                raise OTPmeException(msg)
            x_str = str(x_val)
        # FIXME: Do we need this with python3?
        # Make sure key is of type string.
        if isinstance(x_key, str):
            x_key = str(x_key)

        key_str = f"{x_key}:{x_str}"
        key.append(key_str)

    key = sorted(key)
    key = ",".join(key)
    key = gen_md5(key)
    return key

def string_to_type(value, ignore_int=False, ignore_float=False):
    """ Try to find value type and return value as the correct type. """
    # Non-string values need no conversion.
    if not isinstance(value, str):
        return value

    # Check if value is int() before float() because float can match int but
    # not vice versa.
    if not ignore_int:
        try:
            # FIXME: Workaround to prevent a string (e.g. an OTP)
            #        from beeing treated as int (e.g. 085624).
            #        str(val) should always be equal to str(int(val))
            int_val = int(value)
            if str(int_val) == str(value):
                return int_val
        except Exception:
            pass
    # Check if value is float().
    if not ignore_float:
        try:
            # FIXME: Workaround to prevent a string (e.g. an OTP)
            #        from beeing treated as float (e.g. 461e49).
            #        str(val) should always be equal to str(float(val))
            float_val = float(value)
            if str(float_val) == str(value):
                return float_val
        except Exception:
            pass

    ## Check if value is boolean
    #bool_re = re.compile("True|False", re.IGNORECASE)
    ## Check if value is None
    #none_re = re.compile("None", re.IGNORECASE)

    ## Check for bool(), None and str()
    #if bool_re.match(value):
    #    if value.lower() == "true":
    #        return True
    #    elif value.lower() == "false":
    #        return False
    #elif none_re.match(value):
    #    if value.lower() == "none":
    #        return None
    #else:
    #    return value

    # Check for "True".
    if value.lower() == "true":
        return True
    # Check for "False".
    if value.lower() == "false":
        return False
    # Check for "None".
    if value.lower() == "none":
        return None

    return value

CONF_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

def conf_to_dict(file_content, parameters=None, file_name=None):
    """ Convert config file content (NAME=value) to dict.

    A value is in double or single quotes, which may span lines (they
    are joined without a separator), or without quotes up to the end of
    the line. After the value, "#" starts a comment. A line that is
    none of this raises an OTPmeException that names it: the parser
    before dropped an unquoted value without a word (and failed with a
    TypeError on one in the first line), and a comment after a value
    swallowed the next line into it.
    """
    def wrong_format(number, line):
        msg = _("Wrong config file format: {file}:{number}: {line}")
        msg = msg.format(file=file_name or "config", number=number, line=line)
        return OTPmeException(msg)

    object_config = {}
    lines = file_content.split("\n")
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        number = index
        stripped = line.strip()
        # Skip empty lines and comments.
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            raise wrong_format(number, line)
        name, value = stripped.split("=", 1)
        name = name.strip()
        value = value.strip()
        if not CONF_NAME_RE.match(name):
            raise wrong_format(number, line)
        if value[:1] in ('"', "'"):
            quote = value[0]
            rest = value[1:]
            parts = []
            # A value in quotes ends at the next quote, which may be
            # on a later line.
            while quote not in rest:
                parts.append(rest)
                if index >= len(lines):
                    raise wrong_format(number, line)
                rest = lines[index]
                index += 1
            end = rest.index(quote)
            parts.append(rest[:end])
            tail = rest[end+1:].strip()
            if tail and not tail.startswith("#"):
                raise wrong_format(number, line)
            value = "".join(parts)
        elif value.startswith("#"):
            value = ""
        else:
            # Without quotes a comment starts at " #".
            comment = re.search(r"\s#", value)
            if comment:
                value = value[:comment.start()].rstrip()
        if parameters and name not in parameters:
            continue
        object_config[name] = string_to_type(value)

    return object_config

def convert_listdict(o, keep_unicode_iterkeys=False, keep_unicode_values=False):
    """ Walk list/dict recursive and convert values. """
    if isinstance(o, list):
        new_list = []
        for v in o:
            x = convert_listdict(v)
            new_list.append(x)
        return new_list
    elif isinstance(o, dict):
        new_dict = {}
        for n in o:
            v = o[n]
            if keep_unicode_iterkeys:
                x = n
            else:
                x = convert_listdict(n)
            if keep_unicode_values:
                y = v
            else:
                y = convert_listdict(v)
            new_dict[x] = y
        return new_dict
    else:
        return string_to_type(o)

def get_users_groups(username):
    import pwd
    import grp
    user_info = pwd.getpwnam(username)
    user_gid = user_info.pw_gid
    groups = []
    for g in grp.getgrall():
        if g.gr_gid == user_gid:
            groups.append(g.gr_name)
        elif username in g.gr_mem:
            groups.append(g.gr_name)
    return groups

def get_users_default_group(username):
    import pwd
    import grp
    pw_record = pwd.getpwnam(username)
    gid = pw_record.pw_gid
    group_name = grp.getgrgid(gid).gr_name
    return group_name

def user_exists(username):
    """ Check if given system user exists. """
    import pwd
    try:
        pwd.getpwnam(username)
    except KeyError as err:
        msg = _("System user does not exist: {username}")
        msg = msg.format(username=username)
        raise Exception(msg) from err

def group_exists(groupname):
    """ Check if given system user exists. """
    import grp
    try:
        grp.getgrnam(groupname)
    except KeyError as err:
        msg = _("System group does not exist: {groupname}")
        msg = msg.format(groupname=groupname)
        raise Exception(msg) from err

def contains_non_ascii(string):
    """" Check if string contains non-ascii chars. """
    for i in string:
        if ord(i) > 127 or i in ('\0', '\n', '\r'):
            return True
    return False

def websafe_encode(data):
    """ Encode data websafe base64. """
    import base64
    # Encode data and remove leading padding.
    #encoded_data = base64.urlsafe_b64encode(data).replace('=', '')
    # FIXME: python 3???
    # Make sure data is UTF-8.
    #data = data.encode('utf-8', 'ignore')
    encoded_data = base64.urlsafe_b64encode(data).decode().replace('=', '')
    return encoded_data

def websafe_decode(data):
    """ Decode websafe base64 string. """
    import base64
    # Add required base64 padding.
    pad_len = len(data) % 4
    data = f"{data}{(pad_len * '=')}"
    # Make sure data is UTF-8.
    data = data.encode('utf-8')
    if isinstance(data, bytes):
        data = data.decode()
    # Decode data.
    decoded_data = base64.urlsafe_b64decode(data)
    # FIXME: python 3???
    #decoded_data = base64.urlsafe_b64decode(data).decode()
    #decoded_data = decoded_data.decode()
    return decoded_data

def seed_rng(fork=True, quiet=False):
    """ Reinitialize RNG. """
    import ssl
    from Cryptodome import Random
    from otpme.lib import config

    logger = config.logger
    status = True
    if config.debug_level("forking") == 0:
        quiet = True
    # Fix "AssertionError: PID check failed. RNG must be re-initialized after fork(). Hint: Try Random.atfork()"
    # Caveat: For the random number generator to work correctly, you must
    # call Random.atfork() in both the parent and child processes after
    # using os.fork()
    # https://github.com/dlitz/pycrypto
    if not quiet:
        log_msg = _("Reinitializing RNG.", log=True)[1]
        logger.debug(log_msg)

    if fork:
        try:
            Random.atfork()
            if not quiet:
                log_msg = _("Reinitializing done.", log=True)[1]
                logger.debug(log_msg)
        except Exception as e:
            #config.raise_exception()
            log_msg = _("Reinitializing of RNG failed: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            logger.critical(log_msg)
            status = False

    # Seed random number generator after spawning a child process.
    # https://docs.python.org/2/library/ssl.html#multi-processing
    # https://wiki.openssl.org/index.php/Random_fork-safety
    rand_seed_bytes = 32
    if not quiet:
        log_msg = _("Seeding RNG with {rand_seed_bytes} bytes.",  log=True)[1]
        log_msg = log_msg.format(rand_seed_bytes=rand_seed_bytes)
        logger.debug(log_msg)
    try:
        random_bits = get_random_bytes(rand_seed_bytes)
    except Exception as e:
        random_bits = None
        log_msg = _("Seeding RNG failed: Unable to get random bits: {e}", log=True)[1]
        log_msg = log_msg.format(e=e)
        logger.critical(log_msg)
        status = False

    if random_bits is not None:
        try:
            ssl.RAND_add(random_bits, 0.0)
            if not quiet:
                log_msg = _("Seeding finished.", log=True)[1]
                logger.debug(log_msg)
        except Exception as e:
            log_msg = _("Seeding RNG failed: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            logger.critical(log_msg)
            status = False
    return status

def resolve_uuid(object_uuid, object_type=None, object_types=None):
    """ Resolve UUID to OID. """
    from otpme.lib import oid
    from otpme.lib import config
    from otpme.lib import backend
    from otpme.lib import connections
    if config.use_backend:
        object_id = backend.get_oid(uuid=object_uuid,
                                    object_type=object_type,
                                    object_types=object_types,
                                    instance=True)
    else:
        try:
            hostd_conn = connections.get("hostd")
        except Exception as e:
            msg = _("Error connecting to hostd: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        object_id = hostd_conn.get_oid(object_uuid=object_uuid,
                                    object_type=object_type,
                                    object_types=object_types)
        if object_id:
            object_id = oid.get(object_id)
    if not object_id:
        msg = _("Unable to resolve UUID: {object_uuid}")
        msg = msg.format(object_uuid=object_uuid)
        raise UnknownUUID(msg)
    return object_id

def resolve_oid(object_id):
    """ Resolve OID to UUID. """
    from otpme.lib import config
    from otpme.lib import backend
    from otpme.lib import connections
    if config.use_backend:
        object_uuid = backend.get_uuid(object_id)
    else:
        try:
            hostd_conn = connections.get("hostd")
        except Exception as e:
            msg = _("Error connecting to hostd: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        object_uuid = hostd_conn.get_uuid(str(object_id))
    if not object_uuid:
        msg = _("Unable to resolve OID: {object_id}")
        msg = msg.format(object_id=object_id)
        raise UnknownOID(msg)
    return object_uuid

def object_exists(object_id):
    """ Check if object exists by OID. """
    from otpme.lib import config
    from otpme.lib import backend
    from otpme.lib import connections
    if config.use_backend:
        if backend.object_exists(object_id):
            return True
        return False
    try:
        hostd_conn = connections.get("hostd")
    except Exception as e:
        msg = _("Error connecting to hostd: {e}")
        msg = msg.format(e=e)
        raise OTPmeException(msg) from e
    if hostd_conn.object_exists(str(object_id)):
        return True
    return False

def search(**kwargs):
    """ Do search. """
    from otpme.lib import config
    from otpme.lib import backend
    if config.use_backend:
        result = backend.search(**kwargs)
        return result
    from otpme.lib.classes.command_handler import CommandHandler
    # Without a backend the mgmtd of <realm>/<site> searches. Its
    # "backend search" takes a list of key=value and answers with one
    # result per line. Handing it the keyword arguments of
    # backend.search() was a TypeError: on a client host every signature
    # tag that names an object (signing.py) failed.
    realm = kwargs.pop("realm", None)
    site = kwargs.pop("site", None)
    search_command = []
    for key in ("object_type", "attribute", "value", "return_type"):
        if key not in kwargs:
            continue
        search_command.append(f"{key}={kwargs.pop(key)}")
    if kwargs:
        msg = "Search without backend does not take: {args}"
        msg = msg.format(args=", ".join(sorted(kwargs)))
        raise OTPmeException(msg)
    command_handler = CommandHandler(interactive=False)
    result = command_handler.search(search_command, realm=realm, site=site)
    return [x for x in str(result).split("\n") if x]

def get_agent_vars(string):
    """ Get gpg/ssh-agent variables from string. """
    ssh_agent_name = None
    ssh_agent_pid = None
    ssh_auth_sock = None
    gpg_agent_info = None
    for line in string.split("\n"):
        if line.startswith("SSH_AUTH_SOCK="):
            ssh_auth_sock = re.sub('^SSH_AUTH_SOCK=([^;]*);.*', r'\1', line)
        if line.startswith("SSH_AGENT_PID="):
            ssh_agent_pid = re.sub('^SSH_AGENT_PID=([^;]*)[;]*.*', r'\1', line)
        if line.startswith("GPG_AGENT_INFO="):
            gpg_agent_info = re.sub('^GPG_AGENT_INFO=([^;]*);.*', r'\1', line)
        if line.startswith("SSH_AGENT_NAME="):
            ssh_agent_name = re.sub('^SSH_AGENT_NAME=([^;]*);.*', r'\1', line)
    return ssh_agent_name, ssh_agent_pid, ssh_auth_sock, gpg_agent_info

def start_otpme_agent(user=None, group=True,
    wait_for_socket=True, quiet=True):
    """ Start OTPme agent. """
    # Create otpme-agent instance.
    from otpme.lib import config
    from otpme.lib import system_command
    from otpme.lib.messages import message
    from otpme.lib.classes.otpme_agent import OTPmeAgent
    # Get logger.
    logger = config.logger
    # Check if agent is already running.
    otpme_agent = OTPmeAgent(user=user)
    agent_status, pid = otpme_agent.status(quiet=True)
    if agent_status:
        return True
    if user:
        _user = user
    else:
        _user = config.system_user()
    msg, log_msg = _("Starting otpme-agent ({user})...", log=True)
    msg = msg.format(user=_user)
    log_msg = log_msg.format(user=_user)
    logger.debug(log_msg)
    if not quiet:
        message(msg)
    agent_socket = config.get_agent_socket(user).split(":")[1]
    otpme_agent_bin = f'{config.bin_dir}/otpme-agent'
    command = [ otpme_agent_bin, "start"]
    agent_returncode, \
    agent_stdout, \
    agent_stderr, \
    agent_pid = system_command.run(command=command, user=user, group=group)
    if agent_returncode != 0:
        msg = _("Starting otpme-agent failed: {agent_stderr}")
        msg = msg.format(agent_stderr=agent_stderr)
        raise OTPmeException(msg)
    if not wait_for_socket:
        return
    wait_for_agent_socket(agent_socket=agent_socket)

def stop_otpme_agent(user=None, wait=True, quiet=True):
    """ Start OTPme agent. """
    # Stop otpme-agent instance.
    from otpme.lib.classes.otpme_agent import OTPmeAgent
    # Check if agent is already running.
    otpme_agent = OTPmeAgent(user=user)
    agent_status, pid = otpme_agent.status(quiet=quiet)
    if not agent_status:
        return
    otpme_agent.stop(wait=wait)

def wait_for_agent_socket(user=None, agent_socket=None, quiet=True):
    """ Wait for otpme-agent socket to appear. """
    import time
    from otpme.lib import config
    from otpme.lib.messages import message
    count = 0
    socket_wait = 500
    if agent_socket is None:
        agent_socket = config.get_agent_socket(user=user).split(":")[1]
    if os.path.exists(agent_socket):
        return
    logger = config.logger
    msg, log_msg = _("Waiting for otpme-agent socket...", log=True)
    if not quiet:
        message(msg)
    logger.debug(log_msg)
    while True:
        if count >= socket_wait:
            msg =(_("Timeout waiting for agent socket to appear."))
            raise OTPmeException(msg)
        if os.path.exists(agent_socket):
            # Wait a moment for otpme-agent to listen on the created socket.
            time.sleep(0.01)
            break
        count += 1
        time.sleep(0.01)

def controld_status():
    """ Get controld status. """
    from otpme.lib import config
    from otpme.lib.register import register_module
    from otpme.lib.daemon.controld import ControlDaemon
    register_module("otpme.lib.daemon.controld")
    control_daemon = ControlDaemon(config.controld_pidfile)
    if control_daemon.status(quiet=True)[0]:
        return True
    return False

def start_otpme_daemon():
    """ Start OTPme daemons. """
    # Create otpme-controld instance
    from otpme.lib import config
    from otpme.lib import system_command
    from otpme.lib.register import register_module
    from otpme.lib.daemon.controld import ControlDaemon
    register_module("otpme.lib.daemon.controld")
    # Get logger
    logger = config.logger
    # Check if daemon is already running.
    control_daemon = ControlDaemon(config.controld_pidfile)
    daemon_status, pid = control_daemon.status(quiet=True)
    if daemon_status:
        return True
    log_msg = _("Starting OTPme daemons...", log=True)[1]
    logger.debug(log_msg)
    otpme_daemon_bin = f'{config.bin_dir}/otpme-controld'
    command = [ otpme_daemon_bin, "start" ]
    daemon_returncode, \
    daemon_stdout, \
    daemon_stderr, \
    daemon_pid = system_command.run(command=command)
    if daemon_returncode != 0:
        msg = _("Starting OTPme daemons failed: {daemon_stderr}")
        msg = msg.format(daemon_stderr=daemon_stderr)
        raise Exception(msg)
    return daemon_stdout

def stop_otpme_daemon(kill=False, timeout=None):
    """ Stop OTPme daemons. """
    # Create otpme-controld instance
    from otpme.lib import config
    from otpme.lib import system_command
    from otpme.lib.register import register_module
    from otpme.lib.daemon.controld import ControlDaemon
    register_module("otpme.lib.daemon.controld")
    # Get logger
    logger = config.logger
    # Check if agent is already running
    control_daemon = ControlDaemon(config.controld_pidfile)
    daemon_status, pid = control_daemon.status(quiet=True)
    if not daemon_status:
        return True
    msg, log_msg = _("Stopping OTPme daemons...", log=True)
    print(msg)
    logger.debug(log_msg)
    otpme_daemon_bin = f'{config.bin_dir}/otpme-controld'
    command = [ otpme_daemon_bin, "stop" ]
    if kill:
        command.append("-k")
    if timeout:
        command.append("--timeout")
        command.append(str(timeout))
    daemon_returncode, \
    daemon_stdout, \
    daemon_stderr, \
    daemon_pid = system_command.run(command=command)
    if daemon_returncode != 0:
        msg = _("Stopping OTPme daemons failed: {daemon_stderr}")
        msg = msg.format(daemon_stderr=daemon_stderr)
        raise OTPmeException(msg)
    return daemon_stdout

def get_key_script(username):
    """ Get users key script from mgmtd. """
    from otpme.lib import config
    from otpme.lib.offline_token import OfflineToken
    from otpme.lib.classes.command_handler import CommandHandler

    key_script = None
    key_script_path = None
    key_script_opts = None
    key_script_signs = None

    # Get logger
    logger = config.logger

    # otpme-agent takes the script off the disk, whatever the config
    # says. Asking the servers for it means making a connection, and a
    # connection of ours goes through ourselves -- while we are in the
    # middle of making one: OTPmeAgent.get_daemon_conn() holds the
    # connection lock of the session and is waiting for the signature
    # this script is fetched for. We would be waiting for an answer
    # only we can give.
    #
    # The copy on disk is the one the login verified and saved
    # (OTPmeClient.handle_response()), which is what the servers would
    # send back now.
    agent_mode = config.daemon_mode and config.daemon_name == "agent"

    # What the caller asked for: --api, --fetch-scripts and the mgmtd
    # socket each say where the script is to come from.
    told_where = (config.use_api
                or config.fetch_scripts
                or config.use_mgmtd_socket)
    if agent_mode and told_where:
        # We cannot do as we are told without waiting for ourselves, see
        # above, so the copy on disk it is. Said out loud, because being
        # quietly overruled is what turned a --fetch-scripts that had no
        # effect into "Script not cached" with nothing to point at.
        log_msg = _("Taking the key script from disk although another source was asked for: we are the agent.", log=True)[1]
        logger.warning(log_msg)
    if agent_mode or not told_where:
        try:
            offline_token = OfflineToken()
            offline_token.set_user(user=username)
            key_script_path, \
            key_script_opts, \
            key_script_uuid, \
            key_script_signs, \
            key_script = offline_token.get_script(script_id="key")
            key_mode = offline_token.key_mode
            key_script_source = "offline_token"
        except Exception as e:
            msg, log_msg = _("Unable to get key script from offline tokens: {e}", log=True)
            msg = msg.format(e=e)
            log_msg = log_msg.format(e=e)
            logger.debug(log_msg)
            raise OTPmeException(msg) from e

    if not key_script:
        command_handler = CommandHandler(interactive=False)
        try:
            key_script_path, \
            key_script_opts, \
            key_script_uuid, \
            key_script_signs, \
            key_script = command_handler.get_user_key_script(username=username)
            key_script_source = "server"
        except Exception as e:
            msg, log_msg = _("Error getting user key script from server: {e}", log=True)
            log_msg = log_msg.format(e=e)
            logger.debug(log_msg)
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        try:
            key_mode = command_handler.get_user_key_mode(username=username)
        except Exception as e:
            log_msg = _("Error getting user key mode from server: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            logger.debug(log_msg)
            raise OTPmeException(msg) from e

    if not key_script_path:
        msg = _("User does not have a key script configured.")
        raise OTPmeException(msg)

    if not key_script:
        msg = _("Users key script does not exist or is empty: {key_script_path}")
        msg = msg.format(key_script_path=key_script_path)
        raise OTPmeException(msg)

    return (key_script_path, key_script_opts, key_script_uuid,
            key_script_signs, key_script, key_mode, key_script_source)

def verify_key_script(username, key_script=None,
    key_script_path=None, signatures=None):
    """ Verify users key script signatures. """
    from otpme.lib import config
    from otpme.lib.classes import signing

    if key_script and not key_script_path:
        msg = _("Need 'key_script_path' when 'key_script' is given.")
        raise OTPmeException(msg)

    # Get users key script if none was given.
    if not key_script:
        try:
            key_script_path, \
            key_script_opts, \
            key_script_uuid, \
            key_script_signs, \
            key_script, \
            key_mode, \
            source = get_key_script(username)
        except Exception as e:
            msg = _("Error getting user key script: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        # Do not override given signatures.
        if not signatures and key_script_signs:
            signatures = key_script_signs

    # Get key script singers.
    script_signers = signing.get_signers(signer_type="key_script",
                                            username=username)
    # If no key script signature check is configured we are done.
    if not script_signers:
        return

    # Without signatures verification must fail.
    if not signatures:
        msg = _("Key script verification failed: No key script signatures found.")
        raise OTPmeException(msg)

    # Verify key script. By its path, as script.run() does: a host has no
    # script objects, and the log named the script by its UUID only.
    try:
        signing.verify_signatures(signer_type="key_script",
                                signers=script_signers,
                                signatures=signatures,
                                sign_data=key_script,
                                stop_on_fist_match=True,
                                object_label=key_script_path)
    except OTPmeException as e:
        config.raise_exception()
        msg = _("No valid key script signatures found: {e}")
        msg = msg.format(e=e)
        raise OTPmeException(msg) from e
    except Exception as e:
        config.raise_exception()
        msg = _("Error verifying signatures: {e}")
        msg = msg.format(e=e)
        raise OTPmeException(msg) from e

def run_key_script(username, script_command, script_options=None,
    key_pass=None, key_pass_new=None, private_key=None, aes_pass=None,
    call=True, return_proc=False, key_script=None, key_script_options=None,
    key_script_uuid=None, verify_signatures=True, user=None,
    group=None, disable_ctrl_c=True, no_server=False):
    """
    Run users key script with the given options and optionally verify
    script signatures.
    """
    from otpme.lib import config
    # Get logger
    logger = config.logger

    # If no user is given we run the script as the current system user.
    if user is None:
        user = config.system_user()

    if key_script and not key_script_uuid:
        msg = _("Need 'key_script_uuid' when 'key_script' is given.")
        raise OTPmeException(msg)

    # Get users key script if none was given.
    if not key_script:
        try:
            key_script_path, \
            key_script_opts, \
            key_script_uuid, \
            key_script_signs, \
            key_script, \
            key_mode, \
            source = get_key_script(username)
        except Exception as e:
            msg = _("Error getting user key script: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        # Key script from offline tokens was verified by OTPmeClient().
        if source == "offline_token":
            verify_signatures = False

    if not key_script_path:
        msg = _("User does not have a key script configured.")
        raise OTPmeException(msg)

    if not key_script:
        msg = _("Users key script does not exist or is empty: {key_script_path}")
        msg = msg.format(key_script_path=key_script_path)
        raise OTPmeException(msg)

    log_msg = _("Using key script: {key_script_path}", log=True)[1]
    log_msg = log_msg.format(key_script_path=key_script_path)
    logger.debug(log_msg)

    # Get a copy of our shell environment.
    script_env = os.environ.copy()
    # Make sure the OTPme programs are on the scripts PATH.
    #
    # It calls otpme-user, otpme-tool and the rest by name, and the PATH
    # it gets is ours. A daemon that was started with a small one --
    # otpme-agent through PAM -- would hand it a PATH the programs are
    # not in, and every one of those calls comes back as "No such file
    # or directory": the script then looks like it found nothing, when
    # in truth it could not look.
    # Without a PATH of our own the shell falls back to a default of its
    # own, and naming a directory here takes that default away: the
    # script would find the OTPme programs and lose mkdir and cut. So
    # the system default comes along.
    script_path = script_env.get("PATH") or ""
    if not script_path:
        try:
            script_path = os.confstr("CS_PATH") or ""
        except (AttributeError, ValueError, OSError):
            script_path = ""
    if not script_path:
        script_path = os.defpath.lstrip(os.pathsep)
    if config.bin_dir not in script_path.split(os.pathsep):
        script_path = os.pathsep.join([config.bin_dir, script_path])
    script_env['PATH'] = script_path.strip(os.pathsep)
    # Set username for key script.
    script_env['_OTPME_KEYSCRIPT_USER'] = username
    # What otpme-agent shows when it asks to confirm a use of the PIV
    # card comes from the --reason of this run (see key_script.sh). One
    # we inherited was for another.
    script_env.pop('OTPME_AGENT_REASON', None)
    # Tell the script that it must not ask the servers for anything.
    #
    # Only where the caller knows it would deadlock: signing a SOTP
    # inside otpme-agent (sign_sotp()). Every connection there runs
    # through the agent, and the agent is waiting for this script while
    # holding the connection lock of the session -- so a script that
    # asks the servers waits for an answer only its own caller could
    # give. Everything it needs is here by then: the key from the
    # agent, the script itself from the offline tokens (see
    # get_key_script() above).
    #
    # Failing is the right end for a call that would have waited: the
    # caller gets an error it can report instead of a connection that
    # never comes back.
    if no_server:
        script_env['_OTPME_KEYSCRIPT_NO_SERVER'] = "1"
    # Set private key for key script.
    if private_key:
        script_env['_OTPME_KEYSCRIPT_PRIVATE_KEY'] = private_key
    # Set key password.
    if key_pass:
        script_env['_OTPME_KEYSCRIPT_KEY_PASS'] = key_pass
    # Set new password.
    if key_pass_new:
        script_env['_OTPME_KEYSCRIPT_KEY_PASS_NEW'] = key_pass_new
    # Set AES password.
    if aes_pass:
        script_env['_OTPME_KEYSCRIPT_AES_PASS'] = aes_pass

    # Build key script options.
    if key_script_options is None:
        key_script_options = []
    key_script_options += script_command
    if key_script_opts is not None:
        key_script_options += key_script_opts

    # Make sure script_options is a list.
    if script_options is None:
        script_options = []

    # Make sure we pass API options to key script.
    if config.use_api:
        if config.api_auth_token:
            auth_token_opt = "--auth-token"
            if auth_token_opt not in script_options:
                script_options.insert(0, config.api_auth_token)
                script_options.insert(0, auth_token_opt)
        api_opt = "--api"
        if api_opt not in script_options:
            script_options.insert(0, api_opt)

    if key_mode == "server":
        script_options.insert(0, "--server-key")

    # Add script options.
    key_script_options += script_options

    from otpme.lib import script
    # Run key script.
    return_val = script.run(script_type="key_script",
                        script_uuid=key_script_uuid,
                        script=key_script,
                        script_path=key_script_path,
                        options=key_script_options,
                        return_proc=return_proc,
                        script_env=script_env,
                        verify_signatures=verify_signatures,
                        signatures=key_script_signs,
                        disable_ctrl_c=disable_ctrl_c,
                        user=user,
                        group=group,
                        call=call)
    return return_val

def pkey_encrypt(username, recipient, data, key_mode, disable_ctrl_c=False):
    """ Encrypt a key (of a share, of a password) with the public key
    of <recipient>, with the key script command pkey_encrypt. """
    # Make sure data is bytes.
    if isinstance(data, str):
        data = data.encode()
    # Command for key script.
    script_command = [ "pkey_encrypt" ]
    # Add key mode.
    if key_mode == "server":
        script_command.append("--server-key")
    # Add recipient option.
    script_options = ['-u', recipient]
    # Run key script.
    proc = run_key_script(username=username,
                        call=False,
                        return_proc=True,
                        script_command=script_command,
                        script_options=script_options,
                        disable_ctrl_c=disable_ctrl_c)
    proc.stdin.write(data)
    proc.stdin.flush()
    proc.stdin.close()
    encrypted_share_key = proc.stdout.read()
    proc.wait()
    script_stderr = proc.stderr.read()
    returncode = proc.returncode
    if returncode != 0:
        msg = _("Failed to run key script: {script_stderr}")
        msg = msg.format(script_stderr=script_stderr)
        raise OTPmeException(msg)
    # Make sure share key is string.
    if isinstance(encrypted_share_key, bytes):
        encrypted_share_key = encrypted_share_key.decode()
    return encrypted_share_key

def pkey_decrypt(username, data, key_mode, reason=None, encode=True,
    disable_ctrl_c=False):
    """ Decrypt a key (of a share, of a password) with the private key
    of <username>, with the key script command pkey_decrypt.

    <reason> is what otpme-agent shows when it asks to confirm. """
    import base64
    # Make sure data is bytes.
    if isinstance(data, str):
        data = data.encode()
    # Command for key script.
    script_command = [ "pkey_decrypt" ]
    # Add key mode.
    if key_mode == "server":
        script_command.append("--server-key")
    # Add key script reason.
    if reason is not None:
        script_command.append("--reason")
        script_command.append(reason)
    # Run key script.
    proc = run_key_script(username=username,
                        call=False,
                        return_proc=True,
                        script_command=script_command,
                        disable_ctrl_c=disable_ctrl_c)
    proc.stdin.write(data)
    proc.stdin.flush()
    proc.stdin.close()
    proc.wait()
    decrypted_share_key = proc.stdout.read()
    script_stderr = proc.stderr.read()
    returncode = proc.returncode
    if returncode != 0:
        msg = _("Failed to run key script: {script_stderr}")
        msg = msg.format(script_stderr=script_stderr)
        raise OTPmeException(msg)
    if encode:
        decrypted_share_key = base64.b64encode(decrypted_share_key)
        # Make sure share key is string.
        if isinstance(decrypted_share_key, bytes):
            decrypted_share_key = decrypted_share_key.decode()
    return decrypted_share_key

def sign_sotp(username, sotp, key_mode, share=None,
    daemon=None, encode=True, disable_ctrl_c=False, no_server=False):
    import base64
    # Make sure sotp is bytes.
    if isinstance(sotp, str):
        sotp = sotp.encode()
    # Command for key script.
    script_command = [ "pkey_sign" ]
    # Add key mode.
    if key_mode == "server":
        script_command.append("--server-key")
    # Add key script reason.
    if share is not None:
        reason = f"Share auth: {share}"
        script_command.append("--reason")
        script_command.append(reason)
    if daemon is not None:
        reason = f"Daemon auth: {daemon}"
        script_command.append("--reason")
        script_command.append(reason)
    # no_server: otpme-agent signs while it holds the connection lock of
    # the session, and a connection of the script would go through the
    # agent that is waiting for it, see run_key_script(). Only the agent
    # knows that, so it says so. It cannot be told from config: the
    # mounts of the shares are children of the agent and carry its
    # daemon name, but they hold no lock, and a key that is not in the
    # agent (key mode client) must come from the servers there.
    # Run key script.
    proc = run_key_script(username=username,
                        call=False,
                        return_proc=True,
                        script_command=script_command,
                        no_server=no_server,
                        disable_ctrl_c=disable_ctrl_c)
    proc.stdin.write(sotp)
    proc.stdin.flush()
    proc.stdin.close()
    proc.wait()
    sotp_signature = proc.stdout.read()
    script_stderr = proc.stderr.read()
    returncode = proc.returncode
    if returncode != 0:
        msg = _("Failed to run key script: {script_stderr}")
        msg = msg.format(script_stderr=script_stderr)
        raise OTPmeException(msg)
    if encode:
        sotp_signature = base64.b64encode(sotp_signature)
    # Make sure share key is string.
    if isinstance(sotp_signature, bytes):
        sotp_signature = sotp_signature.decode()
    return sotp_signature

#def get_share_key(username, share_name, disable_ctrl_c=False):
#    import base64
#    from otpme.lib.classes.command_handler import CommandHandler
#    command_args = {'share_name':share_name}
#    command_handler = CommandHandler()
#    encrypted_share_key = command_handler.send_command(daemon="mgmtd",
#                                                    command="user",
#                                                    subcommand="get_share_key",
#                                                    command_args=command_args,
#                                                    object_list=[username],
#                                                    parse_command_syntax=False,
#                                                    client_type="RAPI")
#    share_key = pkey_decrypt(username,
#                                encrypted_share_key,
#                                key_mode=None,
#                                disable_ctrl_c=disable_ctrl_c)
#    try:
#        share_key = base64.b64decode(share_key)
#    except Exception as e:
#        msg = _("Failed to decode share key: {e}")
#        msg = msg.format(e=e)
#        raise OTPmeException(msg)
#    return share_key

def get_agent_user():
    """ Try to get logged in user from otpme-agent. """
    from otpme.lib import config
    from otpme.lib import connections
    if config.use_api:
        return None
    agent_user = None
    agent_conn = None
    # Try to get agent connection
    agent_conn = connections.get("agent")
    try:
        # Try to get logged in user from otpme-agent
        if agent_conn.get_status():
            agent_user = agent_conn.get_user()
    except Exception as e:
        msg = _("Error getting agent connection: {e}")
        msg = msg.format(e=e)
        raise Exception(msg) from e
    return agent_user

def get_user_uuid(username):
    """ Resolve username to UUID. """
    from otpme.lib import config
    from otpme.lib import backend
    from otpme.lib import connections
    if config.use_backend:
        result = backend.search(object_type="user",
                                    attribute="name",
                                    value=username,
                                    return_type="uuid")
        if not result:
            return
        user_uuid = result[0]
    else:
        hostd_conn = connections.get("hostd")
        command = "get_user_uuid"
        command_args = {'username':username}
        status, \
        status_code, \
        response, \
        binary_data = hostd_conn.send(command, command_args)
        if not status:
            return
        user_uuid = response
    return user_uuid

def get_username_by_uuid(uuid):
    """ Resovle UUID to username via hostd. """
    from otpme.lib import config
    from otpme.lib import backend
    from otpme.lib import connections
    if config.use_backend:
        user_oid = backend.get_oid(object_type="user", uuid=uuid, instance=True)
        if not user_oid:
            return None
        user_name = user_oid.name
    else:
        try:
            hostd_conn = connections.get("hostd")
        except Exception as e:
            msg = _("Error connecting to hostd: {e}")
            msg = msg.format(e=e)
            raise Exception(msg) from e
        command_args = {'user_uuid':uuid}
        command = "get_user_name"
        status, \
        status_code, \
        response, \
        binary_data = hostd_conn.send(command, command_args)
        user_name = response
        if not status:
            return None
    return user_name

def get_site_address(realm, site):
    """ Get site address/FQDN. """
    from otpme.lib import config
    from otpme.lib import backend
    from otpme.lib import connections
    if config.use_backend:
        _site = backend.get_object(object_type="site",
                                    name=site,
                                    realm=realm)
        if _site:
            site_address = _site.address
        else:
            msg = _("Unknown site: {site}")
            msg = msg.format(site=site)
            raise OTPmeException(msg)
    else:
        try:
            hostd_conn = connections.get("hostd")
        except Exception as e:
            msg = _("Error connecting to hostd: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        daemon_command = "get_site_address"
        command_args = {
                        'realm' : realm,
                        'site'  : site,
                    }
        status, \
        status_code, \
        response, \
        binary_data = hostd_conn.send(daemon_command, command_args)
        if not status:
            msg = _("Error getting site address from hostd: {response}")
            msg = msg.format(response=response)
            raise ConnectionError(msg)
        site_address = response
    return site_address

def get_site_fqdn(realm, site, mgmt=False):
    """ Get site address/FQDN. """
    from otpme.lib import config
    from otpme.lib import backend
    from otpme.lib import connections
    if config.use_backend:
        _site = backend.get_object(object_type="site",
                                    name=site,
                                    realm=realm)
        if _site:
            if mgmt:
                site_address = _site.mgmt_fqdn
            else:
                site_address = _site.auth_fqdn
        else:
            msg = _("Unknown site: {site}")
            msg = msg.format(site=site)
            raise OTPmeException(msg)
    else:
        try:
            hostd_conn = connections.get("hostd")
        except Exception as e:
            msg = _("Error connecting to hostd: {e}")
            msg = msg.format(e=e)
            raise OTPmeException(msg) from e
        if mgmt:
            daemon_command = "get_site_mgmt_fqdn"
        else:
            daemon_command = "get_site_auth_fqdn"
        command_args = {
                        'realm' : realm,
                        'site'  : site,
                    }
        status, \
        status_code, \
        response, \
        binary_data = hostd_conn.send(daemon_command, command_args)
        if not status:
            msg = _("Error getting site address from hostd: {response}")
            msg = msg.format(response=response)
            raise ConnectionError(msg)
        site_address = response
    return site_address

def get_site_cert(realm, site):
    """ Get site address/FQDN.

    Cached per-process: site certificates don't change during a process
    lifetime under normal operation, and fetching the cert from the local
    hostd involves a full connection setup + protocol round-trip per call.
    In hot loops (e.g. a client that does many logins in a row) this was
    a significant share of client-side CPU. The cache is keyed by
    (realm, site) and tied to the process PID so it resets after fork.
    """
    from otpme.lib import host
    site_cert_file = host.get_cert_file(realm, site)
    if not os.path.exists(site_cert_file):
        msg = _("No such file or directory: {site_cert_file}")
        msg = msg.format(site_cert_file=site_cert_file)
        raise OTPmeException(msg)
    try:
        fd = open(site_cert_file, "r")
    except Exception as e:
        msg = _("Unable to open site cert file: {site_cert_file}: {e}")
        msg = msg.format(site_cert_file=site_cert_file, e=e)
        raise OTPmeException(msg)
    try:
        site_cert = fd.read()
    except Exception as e:
        msg = _("Unable to read site cert file: {site_cert_file}: {e}")
        msg = msg.format(site_cert_file=site_cert_file, e=e)
        raise OTPmeException(msg)
    finally:
        fd.close()
    return site_cert

#def get_site_cert(realm, site):
#    """ Get site address/FQDN.
#
#    Cached per-process: site certificates don't change during a process
#    lifetime under normal operation, and fetching the cert from the local
#    hostd involves a full connection setup + protocol round-trip per call.
#    In hot loops (e.g. a client that does many logins in a row) this was
#    a significant share of client-side CPU. The cache is keyed by
#    (realm, site) and tied to the process PID so it resets after fork.
#    """
#    from otpme.lib import config
#    from otpme.lib import backend
#    from otpme.lib import connections
#    cache_key = (os.getpid(), realm, site)
#    try:
#        return _site_cert_cache[cache_key]
#    except KeyError:
#        pass
#    if config.use_backend:
#        _site = backend.get_object(object_type="site",
#                                    name=site,
#                                    realm=realm)
#        if not _site:
#            msg = _("Unknown site: {site}")
#            msg = msg.format(site=site)
#            raise OTPmeException(msg)
#        site_cert = _site.cert
#        _site_cert_cache[cache_key] = site_cert
#        return site_cert
#    # Get site cert from hostd.
#    try:
#        hostd_conn = connections.get("hostd")
#    except Exception as e:
#        msg = _("Error connecting to hostd: {e}")
#        msg = msg.format(e=e)
#        raise OTPmeException(msg) from e
#    site_cert = hostd_conn.get_site_cert(realm=realm, site=site)
#    _site_cert_cache[cache_key] = site_cert
#    return site_cert

def get_site_trust_status(realm, site):
    """ Get site trust status. """
    from otpme.lib import config
    from otpme.lib import backend
    from otpme.lib import connections

    if config.use_backend:
        # We can always trust users site.
        if config.realm == realm and config.site == site:
            return True
        # Load our site.
        result = backend.search(object_type="site",
                                attribute="name",
                                value=config.site,
                                realm=config.realm,
                                return_type="instance")
        if not result:
            msg = _("Unknown site: {site}")
            msg = msg.format(site=site)
            raise Exception(msg)
        our_site = result[0]
        # Load site we want to connect to.
        result = backend.search(object_type="site",
                                attribute="name",
                                value=site,
                                realm=realm,
                                return_type="instance")
        if not result:
            msg = _("Unknown site: {site}")
            msg = msg.format(site=site)
            raise Exception(msg)
        check_site = result[0]
        if check_site.uuid in our_site.trusted_sites:
            return True
        msg = _("Site not trusted: {check_site}")
        msg = msg.format(check_site=check_site)
        raise SiteNotTrusted(msg)

    # Get daemon connection
    try:
        hostd_conn = connections.get("hostd")
    except Exception as e:
        msg = _("Error connecting to hostd: {e}")
        msg = msg.format(e=e)
        raise Exception(msg) from e
    # Get site trust status.
    hostd_command = "get_site_trust_status"
    command_args = {
                    'realm'     : realm,
                    'site'      : site,
                }
    status, \
    status_code, \
    response, \
    binary_data = hostd_conn.send(command=hostd_command,
                        command_args=command_args)
    if not status:
        msg = _("Unable to get site trust status: {response}")
        msg = msg.format(response=response)
        raise Exception(msg)
    if response == "trusted":
        return True
    raise SiteNotTrusted(response)

def check_login_user(user_name, user_uuid):
    """ Check if the given user/uuid is allowed to login. """
    from otpme.lib import config
    if config.deny_login_users:
        user_allowed = True
        for x in config.deny_login_users:
            if ":" in x:
                name = x.split(":")[0]
                uuid = x.split(":")[1]
            else:
                name = x
                uuid = None
            if user_name == name:
                user_allowed = False
                break
            if user_uuid == uuid:
                user_allowed = False
                break
        if not user_allowed:
            msg = _("User denied by DENY_LOGIN_USERS: {user_name}")
            msg = msg.format(user_name=user_name)
            raise Exception(msg)

    if config.valid_login_users:
        user_allowed = False
        for x in config.valid_login_users:
            if ":" in x:
                name = x.split(":")[0]
                uuid = x.split(":")[1]
            else:
                name = x
                uuid = None
            if user_name == name:
                user_allowed = True
                break
            if user_uuid == uuid:
                user_allowed = True
                break
        if not user_allowed:
            msg = _("User denied: Not found in VALID_LOGIN_USERS: {user_name}")
            msg = msg.format(user_name=user_name)
            raise Exception(msg)

def add_decorators(decorator, blacklist_functions=None,
    blacklist_methods=None, func_names_regex=None):
    """ Add decorators to functions and classes. """
    if blacklist_functions is None:
        blacklist_functions = []
    if blacklist_methods is None:
        blacklist_methods = []
    import importlib
    from otpme.lib import preload
    for x in preload.preload_modules:
        if x == __name__:
            continue
        try:
            module = importlib.import_module(x)
        except ImportError:
            # Optional role-specific dep not installed; skip decorating.
            continue
        add_decorator(decorator, module,
                    blacklist_functions,
                    blacklist_methods,
                    func_names_regex)

def add_decorator(decorator, module, blacklist_functions=None,
    blacklist_methods=None, func_names_regex=None):
    """
    Add decorator if the method/function module matches module name.
    """
    if blacklist_functions is None:
        blacklist_functions = []
    if blacklist_methods is None:
        blacklist_methods = []
    import types
    for x in dir(module):
        module_name = module.__name__
        f = getattr(module, x)
        if isinstance(f, type):
            if f.__module__ != module_name:
                continue
            for y in dir(f):
                try:
                    m = getattr(f, y)
                    m_module = m.__module__
                except Exception:
                    continue
                if m_module != module_name:
                    continue
                class_method = False
                method_path = f"{m.__module__}.{x}.{y}"
                add_method = True
                for x_path in blacklist_methods:
                    if x_path in method_path:
                        add_method = False
                        break
                if func_names_regex:
                    add_method = False
                    for f_regex in func_names_regex:
                        f_re = re.compile(f_regex)
                        if f_re.match(method_path):
                            add_method = True
                            break
                if not add_method:
                    continue
                try:
                    if m.__self__ == f:
                        class_method = True
                except Exception as e:
                    msg = _("Unable to get method type: {method_path}")
                    msg = msg.format(method_path=method_path)
                    raise OTPmeException(msg) from e
                # FIXME: How to add decorator to class method with @classmethod??
                #        "TypeError: unbound method xy() must be called with..."
                if class_method:
                    #msg = _("Skipping @classmethod: {method_path}")
                    #msg = msg.format(method_path=method_path)
                    #error_message(msg)
                    continue
                m_decorator = decorator(m, _otpme_is_class_method=True)
                setattr(f, y, m_decorator)

        elif isinstance(f, types.FunctionType):
            add_method = True
            method_path = f"{f.__module__}.{f.__name__}"
            if func_names_regex:
                add_method = False
                for f_regex in func_names_regex:
                    f_re = re.compile(f_regex)
                    if f_re.match(method_path):
                        add_method = True
                        break
            for x_path in blacklist_functions:
                if x_path in method_path:
                    add_method = False
                    break
            if not add_method:
                continue
            f_decorator = decorator(f)
            setattr(module, x, f_decorator)

def get_console_lang(default="en"):
    """ Return the console/shell language code (e.g. en/de/es/fr/it). """
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        val = os.environ.get(var)
        if not val or val in ("C", "POSIX"):
            continue
        return val.split("_", 1)[0].split(".", 1)[0].lower()
    return default

def get_share_id(share_realm, share_site, share_name):
    """ The ID of a share: <realm>/<site>/<share>.

    The realm is part of it because a share name is only unique within
    its site, and a site name only within its realm. Two realms may well
    have a site of the same name.
    """
    return f"{share_realm}/{share_site}/{share_name}"

def split_share_id(share_id):
    """ The realm, site and name of a share ID.

    A share ID is <realm>/<site>/<share>. Someone who mounts a share may
    leave the realm out and write <site>/<share>: then it is a share of
    our own realm, which is what it is in nearly every case. Anything
    else is not a share ID.
    """
    from otpme.lib import config
    parts = str(share_id).split("/")
    if len(parts) == 2:
        share_realm = config.realm
        share_site, share_name = parts
    elif len(parts) == 3:
        share_realm, share_site, share_name = parts
    else:
        msg = _("Invalid share ID: {share_id}")
        msg = msg.format(share_id=share_id)
        raise OTPmeException(msg)
    if not share_realm or not share_site or not share_name:
        msg = _("Invalid share ID: {share_id}")
        msg = msg.format(share_id=share_id)
        raise OTPmeException(msg)
    return share_realm, share_site, share_name

def get_user_shares(auth_token, host_uuid):
    user_shares = auth_token.get_shares(skip_disabled=True,
                                        return_type="instance")
    shares = {}
    for share in user_shares:
        # A no mount token may mount the share, it just does not get it
        # mounted automatically (see Share.add_no_mount_token()).
        if share.is_no_mount_token(auth_token.uuid):
            continue
        if share.limit_by_hosts:
            if not share.is_assigned_host(host_uuid,
                                    include_groups=True,
                                    include_roles=True):
                continue
        share_nodes = share.get_nodes(include_pools=True,
                                    return_type="instance")
        # A share with no enabled node is not given out.
        if share_nodes:
            node_fqdns = []
            for node in share_nodes:
                node_fqdns.append(node.fqdn)
            share_id = share.share_id
            shares[share_id] = {}
            shares[share_id]['name'] = share.name
            shares[share_id]['realm'] = share.realm
            shares[share_id]['site'] = share.site
            shares[share_id]['nodes'] = node_fqdns
            shares[share_id]['encrypted'] = share.encrypted
            shares[share_id]['sotp_signing'] = share.sotp_signing
            shares[share_id]['mount_timeout'] = share.mount_timeout
    return shares

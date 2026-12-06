# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" Put a password into the clipboard of the desktop, and take it out
again after a while.

For "otpme-pass clipboard". There is no clipboard without a desktop, so
the tools of the desktop do it: wl-copy/wl-paste on Wayland, xclip or
xsel on X11. The password goes to them on stdin, never on the command
line, where every user of the machine could read it in the process
list.

The clear runs in a process of its own that outlives the command. It
knows the SHA256 of the password, not the password, and clears the
clipboard only if it still holds it: something copied in the meantime
stays.
"""
import os
import sys
import shutil
import hashlib
import subprocess

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib.exceptions import *

# Seconds until the clipboard is cleared, as "pass -c" does.
DEFAULT_CLEAR_AFTER = 45

# The process that clears. Its arguments: the seconds to wait, then the
# paste and the clear command, each as a string of words. The SHA256 of
# the password comes on stdin.
CLEAR_SCRIPT = """
import sys, time, shlex, hashlib, subprocess
wait = int(sys.argv[1])
paste = shlex.split(sys.argv[2])
clear = shlex.split(sys.argv[3])
digest = sys.stdin.read().strip()
sys.stdin.close()
time.sleep(wait)
try:
    current = subprocess.run(paste, capture_output=True, timeout=10).stdout
except Exception:
    sys.exit(0)
if hashlib.sha256(current).hexdigest() != digest:
    sys.exit(0)
subprocess.run(clear, input=b"", stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=10)
"""

def get_tools(env=None, which=None):
    """ The commands that copy, paste and clear, for the desktop we run
    in. """
    if env is None:
        env = os.environ
    # Looked up here, not as the default: that is bound at import.
    if which is None:
        which = shutil.which
    if env.get("WAYLAND_DISPLAY"):
        if which("wl-copy") and which("wl-paste"):
            return {
                    'copy'  : ["wl-copy"],
                    'paste' : ["wl-paste", "--no-newline"],
                    'clear' : ["wl-copy", "--clear"],
                    }
        if not env.get("DISPLAY"):
            msg = _("No clipboard tool found: install wl-clipboard.")
            raise OTPmeException(msg)
    if env.get("DISPLAY"):
        if which("xclip"):
            return {
                    'copy'  : ["xclip", "-selection", "clipboard", "-in"],
                    'paste' : ["xclip", "-selection", "clipboard", "-out"],
                    # Empty stdin makes the clipboard empty.
                    'clear' : ["xclip", "-selection", "clipboard", "-in"],
                    }
        if which("xsel"):
            return {
                    'copy'  : ["xsel", "--clipboard", "--input"],
                    'paste' : ["xsel", "--clipboard", "--output"],
                    'clear' : ["xsel", "--clipboard", "--clear"],
                    }
        msg = _("No clipboard tool found: install xclip or xsel.")
        raise OTPmeException(msg)
    msg = _("No clipboard: neither WAYLAND_DISPLAY nor DISPLAY is set.")
    raise OTPmeException(msg)

def copy(text, clear_after=DEFAULT_CLEAR_AFTER, env=None,
    run=subprocess.run, popen=subprocess.Popen):
    """ Put <text> into the clipboard. With <clear_after> seconds (not
    0) a process of its own takes it out again then. """
    tools = get_tools(env=env)
    data = text.encode("utf-8")
    try:
        # xclip and wl-copy fork into the background to serve the
        # clipboard, and the fork keeps stdout and stderr. A pipe there
        # is read until the fork ends, which is when something else is
        # copied: so no pipes, only the exit code.
        result = run(tools['copy'], input=data,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL)
    except Exception as e:
        msg = _("Failed to copy to the clipboard: {error}")
        msg = msg.format(error=e)
        raise OTPmeException(msg) from e
    if result.returncode != 0:
        msg = _("Failed to copy to the clipboard: {command} exited with {code}")
        msg = msg.format(command=tools['copy'][0], code=result.returncode)
        raise OTPmeException(msg)
    if not clear_after:
        return
    import shlex
    digest = hashlib.sha256(data).hexdigest()
    try:
        proc = popen([sys.executable, "-c", CLEAR_SCRIPT,
                    str(int(clear_after)),
                    shlex.join(tools['paste']),
                    shlex.join(tools['clear'])],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    # Not killed with the terminal or the command.
                    start_new_session=True,
                    close_fds=True)
        proc.stdin.write(digest.encode())
        proc.stdin.close()
    except Exception as e:
        msg = _("Copied, but cannot clear the clipboard later: {error}")
        msg = msg.format(error=e)
        raise OTPmeException(msg) from e

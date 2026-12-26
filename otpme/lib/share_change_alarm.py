# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" Say so when somebody changes many files of a share in a short time.

That is what ransomware does, and what fsd can see of it: also on an
encrypted share, where names and content tell it nothing.

Two halves, in two processes:

 1. fsd counts (ChangeCounter), one counter per mount. It counts files
    and not requests, and only files that were there before: unpacking an
    archive is no alarm, encrypting what is there is one.

 2. hostd reports (report()). After the mount fsd runs as the user, who
    may neither write the audit log nor read the password of the mail
    relay.

Nothing is stopped here, it is only reported.
"""
import os
import time
from collections import OrderedDict

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import config
from otpme.lib import multiprocessing
from otpme.lib.audit import emit_audit

# Seconds without another alarm after one: per mount in fsd, and per user
# and share in hostd.
ALARM_PAUSE = 600
# How many of the changed files a report names.
MAX_REPORT_PATHS = 5
MAX_REPORT_PATH_LEN = 256
# How many files made on this mount we remember. The oldest is forgotten
# first and then counts like any other file.
MAX_CREATED = 10000

OVERWRITTEN = "overwritten"
RENAMED = "renamed"
DELETED = "deleted"
CHANGE_TYPES = (OVERWRITTEN, RENAMED, DELETED)

class ChangeCounter(object):
    """ Count the files changed within the last <window> seconds.

    Each file once, whatever happens to it: overwritten and then renamed
    is one file. <limit> files make a report, see take_report().
    """
    def __init__(self, limit, window, clock=time.monotonic):
        self.limit = limit
        self.window = window
        self.clock = clock
        # path -> (time, type of change, name to report). The one changed
        # last is at the end, so what is too old is at the start.
        self.changed = OrderedDict()
        # The files and directories made on this mount.
        self.created = OrderedDict()
        self.pause_until = None
        self.report = None

    def _changed(self, path, change_type, name=None):
        now = self.clock()
        if self.pause_until is not None:
            if now < self.pause_until:
                return
            self.pause_until = None
        known = self.changed.pop(path, None)
        if known is not None:
            name = known[2]
        self.changed[path] = (now, change_type, name or path)
        while self.changed:
            oldest = next(iter(self.changed))
            if now - self.changed[oldest][0] < self.window:
                break
            self.changed.pop(oldest)
        if len(self.changed) < self.limit:
            return
        report = dict.fromkeys(CHANGE_TYPES, 0)
        for x_change in self.changed.values():
            report[x_change[1]] += 1
        report['window'] = self.window
        report['paths'] = [x[2] for x in self.changed.values()][:MAX_REPORT_PATHS]
        self.report = report
        self.changed.clear()
        self.pause_until = now + ALARM_PAUSE

    def add_created(self, path):
        self.created.pop(path, None)
        self.created[path] = True
        while len(self.created) > MAX_CREATED:
            self.created.popitem(last=False)

    def add_overwritten(self, path):
        if path in self.created:
            return
        self._changed(path, OVERWRITTEN)

    def add_deleted(self, path):
        if self.created.pop(path, None):
            return
        self._changed(path, DELETED)

    def add_renamed(self, old, new, replaced=False, is_dir=False):
        """ <replaced>: there was a file at <new>. """
        ours = self.created.pop(old, None)
        replaced = replaced and new not in self.created
        self.created.pop(new, None)
        if ours:
            # The way editors and rsync save a file: a new one takes the
            # place of the old one.
            if replaced:
                self._changed(new, OVERWRITTEN)
            self.add_created(new)
        else:
            # It is counted by its new name from now on, and reported by
            # the one it had.
            known = self.changed.pop(old, None)
            self._changed(new, RENAMED, name=known[2] if known else old)
        if not is_dir:
            return
        # What we made in there has moved along.
        prefix = f"{old}/"
        for x_path in [x for x in self.created if x.startswith(prefix)]:
            self.created.pop(x_path)
            self.created[f"{new}/{x_path[len(prefix):]}"] = True

    def take_report(self):
        """ The report that is waiting, once, or None. """
        report = self.report
        self.report = None
        return report

def clean_path(path):
    """ <path> for a log line or a mail. A file name may hold a newline,
    and what follows it would look like a line of its own. """
    path = str(path)[:MAX_REPORT_PATH_LEN]
    return "".join(x if x.isprintable() else x.encode("unicode_escape").decode()
                    for x in path)

def _count(value):
    """ A number of a report, which any local user can send us. """
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value

def in_pause(user_uuid, share_uuid):
    """ Whether this user had an alarm on this share a moment ago. Starts
    the pause if not. """
    key = f"{user_uuid}:{share_uuid}"
    now = time.time()
    try:
        last_alarm = multiprocessing.share_change_alarms.get(key)
    except KeyError:
        last_alarm = None
    if last_alarm is not None:
        if 0 <= now - last_alarm < ALARM_PAUSE:
            return True
    multiprocessing.share_change_alarms.add(key, now, expire=ALARM_PAUSE)
    return False

def get_mail_settings(share):
    """ What send_mail() needs, None where no mail is wanted. """
    mail_to = share.get_config_parameter("share_change_alarm_mail_to")
    if not mail_to:
        return None
    mail_from = share.get_config_parameter("share_change_alarm_mail_from")
    server = share.get_config_parameter("smtp_relay_server")
    if not mail_from or not server:
        log_msg = _("Cannot send share change alarm: share_change_alarm_mail_from or smtp_relay_server not configured.", log=True)[1]
        config.logger.warning(log_msg)
        return None
    username = None
    password = None
    if share.get_config_parameter("smtp_relay_auth"):
        username = share.get_config_parameter("smtp_relay_username")
        password = share.get_config_parameter("smtp_relay_password")
    return {
            'mail_from' : mail_from,
            'mail_to'   : mail_to,
            'server'    : server,
            'port'      : share.get_config_parameter("smtp_relay_port") or 25,
            'starttls'  : bool(share.get_config_parameter("smtp_relay_starttls")),
            'username'  : username,
            'password'  : password,
            }

def send_alarm_mail(mail_settings, subject, message):
    """ Never fatal: the alarm is in the logs already. """
    from otpme.lib.mail import send_mail
    try:
        send_mail(subject=subject, message=message, timeout=10, **mail_settings)
    except Exception as e:
        log_msg = _("Failed to send share change alarm: {error}", log=True)[1]
        log_msg = log_msg.format(error=e)
        config.logger.warning(log_msg)

def report(share, user, host_name, changes):
    """ Write an alarm to the log and the audit log, and mail it.

    <changes> is what ChangeCounter made, but it came over the socket of
    hostd, so nothing in it is taken as it is. Returns whether there was
    an alarm.
    """
    if not share.get_config_parameter("share_change_alarm"):
        return False
    if in_pause(user.uuid, share.uuid):
        return False
    counts = {x: _count(changes.get(x)) for x in CHANGE_TYPES}
    window = _count(changes.get('window'))
    paths = changes.get('paths')
    if not isinstance(paths, list):
        paths = []
    paths = [clean_path(x) for x in paths[:MAX_REPORT_PATHS]]
    host_name = clean_path(host_name)

    log_msg = _("Many files changed on share '{share}' by user '{user}' from host '{host}' within {window} seconds: {overwritten} overwritten, {renamed} renamed, {deleted} deleted, for example: {paths}", log=True)[1]
    log_msg = log_msg.format(share=share.name, user=user.name, host=host_name,
                            window=window, paths=", ".join(paths), **counts)
    config.logger.warning(log_msg)
    emit_audit("Share", "change_alarm", level="warning",
                share=share.name, user=user.name, host=host_name,
                window=window, paths=", ".join(paths), **counts)

    mail_settings = get_mail_settings(share)
    if not mail_settings:
        return True
    subject = _("OTPme: many files changed on share '{share}'")
    subject = subject.format(share=share.name)
    message = _("User '{user}' changed many files on share '{share}' from host '{host}' within {window} seconds.")
    message = message.format(user=user.name, share=share.name,
                            host=host_name, window=window)
    lines = [message, ""]
    lines.append(_("Overwritten: {count}").format(count=counts[OVERWRITTEN]))
    lines.append(_("Renamed: {count}").format(count=counts[RENAMED]))
    lines.append(_("Deleted: {count}").format(count=counts[DELETED]))
    lines.append("")
    lines.append(_("Some of the files (encrypted names on an encrypted share):"))
    lines += paths
    # In a thread: fsd waits for our answer, and with it the check whether
    # the mount may go on.
    multiprocessing.start_thread(name="share_change_alarm",
                                target=send_alarm_mail,
                                target_args=(mail_settings, subject,
                                            "\n".join(lines)))
    return True

# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import hmac
import time

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import config
from otpme.lib import stuff
from otpme.lib import mschap_util
from otpme.lib.otp.motp import motp
from otpme.lib.encryption import hash_password

from otpme.lib.exceptions import *

REGISTER_BEFORE = []
REGISTER_AFTER = [
                #"otpme.lib.classes.token",
                "otpme.lib.encryption.pbkdf2",
                ]

def register():
    register_config()

def register_config():
    """ Register config stuff. """
    # SOTP len (used by otpme-agent when generating SOTP)
    config.register_config_var("sotp_len", int, 16)
    # An SOTP is verified 30 seconds in the past and the future (timestep is in 10
    # seconds)
    config.register_config_var("sotp_timedrift_tolerance", int, 30)
    config.register_config_var("sotp_validity_time", int, 60)

def derive_rsp(secret, hash_type, salt, rsp_len=None):
    """ Derive RSP from secret. """
    if rsp_len is None:
        rsp_len = config.rsp_len
    result = hash_password(secret, hash_type=hash_type,
                            salt=salt,
                            iterations=1,
                            quiet=True)
    rsp = result['hash'][0:rsp_len]
    return rsp

def _secret(password_hash, session_uuid=None, access_group=None,
    share=None, cluster_session_key=None):
    """ What the OTP is made of: password_hash, in front of it what the
    OTP is for, so an OTP for one thing is never good for another.

    cluster_session_key is for the cluster key of a site (clusterd):
    the session key of the connection, as bind_challenge() takes it.
    The key itself never goes over the wire, and the OTP is good for
    this one connection only. Hashed, as bind_challenge() does, so the
    session key is in no MD5 input. """
    if session_uuid is not None:
        return f"RENEG:{password_hash}:{session_uuid}"
    if cluster_session_key is not None:
        binding = stuff.gen_sha256(cluster_session_key)
        return f"CLUSTER:{binding}:{password_hash}"
    if access_group:
        return f"{access_group}:{password_hash}"
    if share:
        return f"{share}:{password_hash}"
    return password_hash

def verify(password_hash, epoch_time=None, validity_range=None,
    reneg=False, password=None, challenge=None, session_uuid=None,
    response=None, sotp_len=None, access_group=None, share=None,
    cluster_session_key=None):
    """ Verify session OTP. """
    if sotp_len is None:
        sotp_len = config.sotp_len

    if not epoch_time:
        # We need SOTPs in 1 second timestep because fuse mount
        # and key script sends OTPs one after another.
        epoch_time = int(time.time())

    if not validity_range:
        # Calculate SOTP validity times.
        validity_times = motp.get_validity_times(
                        validity_time=config.sotp_validity_time,
                        timedrift_tolerance=config.sotp_timedrift_tolerance,
                        full_epoch_time=epoch_time)
        # Get epoch time that honors timedrift values.
        epoch_time = validity_times[0]
        validity_range = validity_times[1]

    # Check for renegotiation OTP if needed
    if reneg:
        if not session_uuid:
            msg = _("Missing session_uuid on reneg.")
            raise OTPmeException(msg)
        secret = _secret(password_hash, session_uuid=session_uuid)
    else:
        secret = _secret(password_hash, access_group=access_group,
                        share=share, cluster_session_key=cluster_session_key)

    # If we got a password from a clear-text request we have to verify it
    # against all possible SOTPs for the given validity range.
    if password:
        # Not str: no OTP of ours, and compare_digest() would raise.
        if not isinstance(password, str):
            return False
        password = password.encode()
        valid_otps = motp.generate(epoch_time=epoch_time,
                                    secret=secret,
                                    otp_count=validity_range,
                                    otp_len=sotp_len)
        # In constant time: an == stops at the first character that
        # differs, and how soon it stops tells how much was right.
        found = False
        for o in valid_otps:
            if hmac.compare_digest(o.encode(), password):
                found = True
        return found
    else:
        # If we got a MSCHAP challenge/response pair we have to verify the hash
        # of all possible SOTPs for the given validity range.
        for o in motp.generate(epoch_time=epoch_time, secret=secret,
                                otp_count=validity_range, otp_len=sotp_len):
            o_hash = stuff.gen_nt_hash(o)
            mschap_verify_status, nt_key = mschap_util.verify(o_hash,
                                                            challenge,
                                                            response)
            if mschap_verify_status:
                return mschap_verify_status, nt_key, o, o_hash
        return False, None, None, None

def gen(epoch_time=None, password_hash=None, sotp_len=None, reneg=False,
    session_uuid=None, rsp_hash_type=None, access_group=None, share=None,
    cluster_session_key=None):
    """ Generate session OTP. """
    if not epoch_time:
        # We need SOTPs in 1 second timestep because fuse mount
        # and key script sends OTPs one after another.
        epoch_time = int(time.time())

    if sotp_len is None:
        sotp_len = config.sotp_len

    # Generate renegotiation OTP if needed.
    if reneg:
        if not rsp_hash_type:
            msg = _("Need <rsp_hash_type>.")
            raise OTPmeException(msg)
        if not session_uuid:
            msg = _("Need session_uuid on reneg.")
            raise OTPmeException(msg)
        secret = _secret(password_hash, session_uuid=session_uuid)
        reneg_salt = stuff.gen_secret(32)
    else:
        secret = _secret(password_hash, access_group=access_group,
                        share=share, cluster_session_key=cluster_session_key)

    # Generate OTP.
    otp = motp.generate(epoch_time=epoch_time,
                        secret=secret,
                        otp_count=1,
                        otp_len=sotp_len)
    if reneg:
        # Generate new RSP.
        new_pass = derive_rsp(secret=otp,
                    hash_type=rsp_hash_type,
                    salt=reneg_salt)
        return otp, reneg_salt, new_pass
    return otp

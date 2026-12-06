# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
#import pyotp
import hashlib
from typing import Union

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import backend
from otpme.lib.audit import audit_log
from otpme.lib.changelog import object_changelog
from otpme.lib.classes.token import Token
from otpme.lib.locking import object_lock
from otpme.lib.encoding.base import decode
from otpme.lib.encoding.base import encode
from otpme.lib.otpme_acl import check_acls
from otpme.lib.job.callback import JobCallback
from otpme.lib.typing import match_class_typing

from otpme.lib.exceptions import *

logger = config.logger

default_callback = config.get_callback()

@match_class_typing
class OathToken(Token):
    """ Base class for OATH tokens. """
    oidc_amr_values = ['otp']

    def __init__(self, *args, **kwargs):
        self.pin = None
        self.pin_len = None
        self.pin_enabled = True
        self.valid_modes = [ 'mode1', 'mode2' ]
        self.pin_mandatory = True
        self.secret = None
        self.server_secret = None
        self.secret_encoding = "base32"
        self.supports_qrcode = True
        self.otp_len = 6
        super().__init__(*args, **kwargs)
        # Default token mode should be mode2 which is more secure for offline
        # usage. This value must be initialized after super().
        self.mode = "mode2"
        # In mode2 the PIN is kept as hash only, see set_pin_hash(). After
        # super() as well: a list attribute needs what it sets up.
        self.pin_hash = None
        self.pin_hash_params = None

    def _get_object_config(self, token_config: Union[dict,None]=None):
        """ Merge the PIN hash of mode2 into the config of TOTP/HOTP. """
        oath_config = {
            'PIN_HASH'                  : {
                                            'var_name'      : 'pin_hash',
                                            'type'          : str,
                                            'required'      : False,
                                            'encryption'    : config.disk_encryption,
                                        },

            'PIN_HASH_PARAMS'           : {
                                            'var_name'      : 'pin_hash_params',
                                            'type'          : list,
                                            'required'      : False,
                                        },
            }
        if token_config:
            oath_config.update(token_config)
        return super()._get_object_config(token_config=oath_config)

    # set_pin_hash(), clear_pin_hash() and verify_pin_hash() are in
    # Token: in mode2 the OTP secret is derived from server_secret and
    # the PIN, and the hash lets the node check the PIN after the OTP.

    def get_offline_config(self, second_factor_usage: bool=False):
        """ Get offline config of token. (e.g. without PIN). """
        # Make sure our object config is up-to-date.
        self.update_object_config()
        # Get a copy of our object config.
        offline_config = self.object_config.copy()
        # In offline mode we never need the PIN. Nor its hash: a host
        # that has it finds a short PIN by trying them all.
        offline_config['PIN'] = None
        offline_config['PIN_HASH'] = None
        offline_config['PIN_HASH_PARAMS'] = None

        need_encryption = True
        if self.mode == "mode1":
            # In mode1 we do not need the server secret in offline config.
            offline_config['SERVER_SECRET'] = ''
            if not self.pin_enabled:
                need_encryption = False

        if self.mode == "mode2":
            # In mode2 there should be no HOTP secret so make sure we empty it.
            offline_config['SECRET'] = ''
            # In mode2 the offline config carries the server secret, without
            # the PIN and without the OTP secret, and is stored unencrypted:
            # encrypting it with a key from the PIN (as in mode1) would only
            # give a short PIN to try against.
            #
            # With the server secret any PIN gives an OTP secret, but only a
            # host takes such an OTP: it has no PIN hash. The nodes check the
            # PIN against its hash (OathToken.set_pin_hash()), so the server
            # secret alone logs nobody in there. It is the whole token only
            # with the real PIN as well, e.g. read off a login on a
            # compromised host. The offline tokens are therefore for root
            # and the OTPme user only (OfflineToken.set_user()), and a host
            # where root was taken over needs a new PIN, and with it a new
            # secret, for every user that logged in there offline.
            need_encryption = False

        # FIXME: how to decided if encryption is needed in second factor usage??
        # When used as second factor token (e.g. with ssh or password token) it
        # is probably saver to encrypt our config. If the first factor token is
        # a weak password this may not be true but we currently have no way to
        # get this info at this stage.
        if second_factor_usage:
            need_encryption = True
        else:
            # When not used as second factor token remove PIN len from config to
            # make brute force attacks harder.
            offline_config['PIN_LEN'] = None

        offline_config['NEED_OFFLINE_ENCRYPTION'] = need_encryption

        return offline_config

    def get_secret(
        self,
        pin: Union[str,None]=None,
        mode: Union[str,None]=None,
        encoding: str="base32",
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Get token secret """
        if not mode:
            mode = self.mode

        if mode == "mode1":
            secret = str(self.secret)
        else:
            if not pin:
                msg = _("Cannot generate secret without PIN.")
                return callback.error(msg)
            server_secret = self.server_secret
            hash_string = f"{pin}{server_secret}".encode()
            sha512 = hashlib.sha512()
            sha512.update(hash_string)
            secret = sha512.hexdigest()
            secret = secret[0:self.secret_len]

            if self.secret_encoding == "base32":
                secret = encode(secret, "base32")

        if encoding == "hex":
            if self.secret_encoding == "base32":
                secret = decode(secret, "base32")
                secret = encode(secret, "hex")

        if encoding == "base32":
            if self.secret_encoding == "hex":
                secret = decode(secret, "hex")
                secret = encode(secret, "base32")

        if _caller == "API":
            return secret
        return callback.ok(secret)

    @check_acls(['edit:mode'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change mode to {new_mode}")
    def change_mode(
        self,
        new_mode: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change token operation mode. """
        # Make sure new mode is of type string.
        new_mode = str(new_mode)

        if not new_mode in self.valid_modes:
            msg = _("Unknown mode: {mode}")
            msg = msg.format(mode=new_mode)
            return callback.error(msg)

        if new_mode == self.mode:
            msg = _("Token already in mode: {mode}")
            msg = msg.format(mode=new_mode)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_mode",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        if new_mode == "mode1":
            if not force:
                pin = callback.askpass(_("Please enter PIN: "))
                if len(pin) != self.pin_len:
                    msg = _("Invalid PIN.")
                    return callback.error(msg)
                self.secret = self.get_secret(pin=pin,
                                            encoding=self.secret_encoding)
                self.pin = pin
            # Mode1 keeps the PIN itself.
            self.clear_pin_hash()
            self.pin_mandatory = False
            return_message = _("Token switched to mode1.")

        if new_mode == "mode2":
            # The PIN mode2 is checked with, see set_pin_hash(). Switched
            # with force nobody gave one: the token logs in nobody until
            # change_pin sets one.
            self.clear_pin_hash()
            # If we have a server secret we can try to switch back to mode2
            # without re-deploying token.
            if self.server_secret:
                if not force:
                    pin_otp = None
                    if not pin_otp:
                        pin_otp = callback.askpass(_("Please enter PIN+OTP: "))

                    if pin_otp is None:
                        return callback.error(_("Unable to get PIN+OTP."))

                    # Make sure PIN+OTP is str().
                    pin_otp = str(pin_otp)

                    # Split OTP in PIN and OTP.
                    try:
                        pin = pin_otp[:self.pin_len]
                    except ValueError:
                        msg = _("Unable to get PIN.")
                        return callback.error(msg)

                    # Generate secret from server secret and PIN.
                    secret = self.get_secret(pin=pin,
                                            mode="mode2",
                                            encoding="base32",
                                            callback=callback)
                    # Verify OTP.
                    if not self.verify_otp(otp=pin_otp, secret=secret, mode="mode2"):
                        msg = _("Wrong PIN or token out of sync.")
                        return callback.error(msg)

                    # Make sure OTP cannot be re-used.
                    otp = pin_otp[self.pin_len:]
                    try:
                        self.add_used_otp(otp=otp)
                    except Exception as e:
                        msg = _("Error adding OTP to list of used OTPs: {error}")
                        msg = msg.format(error=e)
                        return callback.error(msg)
                    self.set_pin_hash(pin)

                return_message = _("Token switched to mode2.")
            else:
                msg = _("WARNING: Changing token mode to 'mode2' requires re-deployment of the token!")
                callback.send(msg)
                if not force:
                    new_pin = None
                    while True:
                        new_pin1 = callback.askpass(_("New PIN:"), null_ok=True)
                        new_pin1 = str(new_pin1)
                        try:
                            int(new_pin1)
                        except ValueError:
                            msg = _("PIN must be numerical.")
                            callback.error(msg)
                            continue
                        if len(new_pin1) == 0:
                            if new_pin:
                                break
                            continue
                        if not self.check_pin(pin=new_pin1, callback=callback):
                            continue
                        new_pin2 = callback.askpass(_("Repeat PIN: "))
                        if new_pin1 == new_pin2:
                            new_pin = new_pin1
                            break
                    self.server_secret = stuff.gen_secret(self.secret_len, "base32")
                    token_secret = self.get_secret(pin=new_pin,
                                                mode="mode2",
                                                encoding=self.secret_encoding,
                                                callback=callback)
                    self.set_pin_hash(new_pin)
                    msg = _("New token secret: {secret}")
                    return_message = msg.format(secret=token_secret)
                    msg = _("Please re-sync token after deploying secret to token!")
                    callback.send(msg)
            self.pin = None
            self.secret = None
            self.pin_enabled = True
            self.pin_mandatory = True

        # Set new mode.
        self.mode = new_mode

        callback.send(return_message)

        return self._cache(callback=callback)

    def _enable_pin(self, *args, callback=default_callback, **kwargs):
        """ Enable token PIN. """
        return True

    def _disable_pin(
        self,
        pre: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Disable token PIN. """
        if not pre:
            return True
        if self.mode == "mode2":
            if self.allow_offline:
                msg = _("WARNING: Offline usage is enabled for this token. Anybody who is able to access the offline token file is able to use it for login.")
                callback.send(msg)
        return True

    def _change_secret(
        self,
        secret: Union[str,None]=None,
        pre: bool=False,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Handle stuff when changing token secret """
        if self.mode == "mode2":
            if pre:
                msg = _("WARNING: Changing the secret of a token in mode2 is not supported. The secret changes if you change the PIN.")
                callback.send(msg)
                return callback.error()
        else:
            if pre:
                msg = _("WARNING: Changing the secret requires a re-deployment of the token.")
                callback.send(msg)
                msg = _("Change token secret?: ")
                if self.ask_change_confirmation(msg, force=force, callback=callback):
                    return callback.ok()
                return callback.error()
            if not pre:
                msg = _("Please re-sync token after changing the secret!")
                callback.send(msg)
            self.server_secret = None
        return callback.ok()

    def change_pin(
        self,
        *args,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Change token PIN. """
        result = super().change_pin(*args, callback=callback, **kwargs)
        if not result:
            return result
        if self.mode == "mode2":
            # Kept as hash only, see set_pin_hash().
            self.set_pin_hash(self.pin)
            self.pin = None
        else:
            self.clear_pin_hash()
        return self._cache(callback=callback)

    def _change_pin(
        self,
        pin: Union[str,None]=None,
        pre: bool=False,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Handle stuff when changing token PIN """
        if pre:
            return callback.ok()

        if self.mode == "mode2":
            msg = _("WARNING: Changing the PIN of a token in mode2 requires a re-deployment of the token.")
            callback.send(msg)
            msg = _("Change token PIN?: ")
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.error()
            self.server_secret = stuff.gen_secret(self.secret_len, "base32")
            token_secret = self.get_secret(pin=pin,
                                        encoding=self.secret_encoding,
                                        callback=callback)
            msg = _("New token secret: {secret}")
            msg = msg.format(secret=token_secret)
            callback.send(msg)
            msg = _("Please re-sync token after deploying secret to token!")
            callback.send(msg)

        elif self.server_secret:
            msg = _("WARNING: This token was previously used in mode2. Changing the PIN requires a re-deployment when changing back to mode2.")
            callback.send(msg)
            msg = _("Change token PIN?: ")
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.error()
            self.server_secret = None

        # Update PIN length.
        self.pin_len = len(pin)

        return callback.ok()

    def _enable_offline(
        self,
        pre: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Handle stuff when enabling offline mode. """
        if pre:
            if self.mode == "mode1":
                msg = _("WARNING: Anybody who gets access to the offline token file is able to use it for logins and can see your PIN in clear-text!!")
                callback.send(msg)
                msg = _("You should consider changing token mode to mode2!!")
                callback.send(msg)
            else:
                msg = _("INFO: Offline OTP tokens are by design vulnerable for brute force attacks if an attacker is able to steal them (e.g. from a notebook)")
                callback.send(msg)
        return True

    @check_acls(['test'])
    def test(
        self,
        password: Union[str,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Test if the given OTP can be verified by this token. """
        ok_message = _("Token verified successful.")
        error_message = _("Token verification failed.")
        if self.pin_enabled:
            otp_prompt = _("PIN+OTP: ")
        else:
            otp_prompt = _("OTP: ")
        if not password:
            password = callback.askpass(otp_prompt)
            password = str(password)
        if not password:
            return callback.error(_("Unable to get password."))
        status = self.verify_otp(otp=password, **kwargs)
        if status:
            return callback.ok(ok_message)
        return callback.error(error_message)

    def verify(
        self,
        challenge: Union[str,None]=None,
        response: Union[str,None]=None,
        **kwargs,
        ):
        """ Call default verify method. """
        if challenge and response:
            return self.verify_mschap_otp(challenge=challenge,
                                            response=response,
                                            **kwargs)
        return self.verify_otp(**kwargs)

    def verify_static(self, **kwargs):
        """ Verify given password against 'password' token. """
        msg = _("Verifying static passwords is not supported with token type: '{token_type}'.")
        msg = msg.format(token_type=self.token_type)
        raise OTPmeException(msg)

    def verify_mschap_static(self, **kwargs):
        """ Verify MSCHAP challenge/response against static passwords. """
        msg = _("Verifying an static MSCHAP request is not supported with token type '{token_type}'.")
        msg = msg.format(token_type=self.token_type)
        raise OTPmeException(msg)

    @check_acls(['generate:otp'])
    def gen_mschap(
        self,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Generate MSCHAP challenge response stuff for testing. """
        if self.mode == "mode2":
            msg = _("Cannot gen MSCHAP data in mode2.")
            return callback.error(msg)

        pin = None
        if self.mode == "mode1":
            if self.pin_enabled:
                pin = self.pin

        if run_policies:
            try:
                self.run_policies("gen_mschap",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        otp = self.gen_otp(prefix_pin=pin, verify_acls=False)

        return super()._gen_mschap(password=otp, callback=callback)

    @object_lock(full_lock=True)
    def pre_deploy(
        self,
        _caller: str="API",
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        response = {
                'secret_len'    : self.secret_len,
                }
        return callback.ok(response)

    @object_lock(full_lock=True)
    @backend.transaction
    def _add(
        self,
        mode: str="mode2",
        gen_qrcode: bool=True,
        no_token_infos: bool=False,
        verify_acls: bool=True,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add a token. """
        # Set mode.
        self.mode = mode
        self.pin_enabled = True
        # Gen server secret.
        if self.mode == "mode1":
            token_secret = stuff.gen_secret(self.secret_len, "base32")
            self.secret = token_secret
        elif self.mode == "mode2":
            self.server_secret = stuff.gen_secret(self.secret_len, "base32")
        else:
            msg = _("Invalid mode: {mode}")
            msg = msg.format(mode=mode)
            return callback.error(msg)
        # Gen PIN.
        pin = stuff.gen_pin(self.default_pin_len)
        self.pin = pin
        self.pin_len = self.default_pin_len
        # Get token secret.
        if self.mode == "mode2":
            token_secret = self.get_secret(pin=pin,
                                        encoding=self.secret_encoding,
                                        callback=callback)
            # Kept as hash only, see set_pin_hash(). The PIN is shown
            # below the one time it is known.
            self.set_pin_hash(pin)
            self.pin = None
        # Generate salt for used OTP hashes.
        self.used_otp_salt = stuff.gen_secret(32)
        return_message = None
        if not no_token_infos:
            # Asked whatever verify_acls says: that only tells whether
            # the creator may add the token, User.add() gives False for
            # the default token of a new user. view:initial_secret and
            # view:initial_pin show them now, when the token is made,
            # but not later. Secrets: plain view must not show them,
            # see otpme_acl.check_acl().
            show_secret = self.verify_acl("view_all:secret") \
                        or self.verify_acl("view_all:initial_secret")
            show_pin = self.verify_acl("view_all:pin") \
                        or self.verify_acl("view_all:initial_pin")
            if not show_secret:
                gen_qrcode = False
            if gen_qrcode:
                # The QR code holds the secret, so who may see the
                # secret may see it.
                term_qrcode = self.gen_qrcode(pin=pin,
                                            verify_acls=False,
                                            run_policies=False)
                return_message = term_qrcode
            if show_secret:
                if return_message:
                    msg = _("{message}Token secret: {secret}")
                    return_message = msg.format(message=return_message, secret=token_secret)
                else:
                    msg = _("Token secret: {secret}")
                    return_message = msg.format(secret=token_secret)
            else:
                message = _("Token secret not shown. This needs the ACL view:initial_secret.")
                if return_message:
                    return_message = f"{return_message}\n{message}"
                else:
                    return_message = message
            if show_pin:
                msg = _("Token PIN: {pin_value}")
                message = msg.format(pin_value=pin)
                if return_message:
                    return_message = f"{return_message}\n{message}"
                else:
                    return_message = message
            else:
                message = _("Token PIN not shown. This needs the ACL view:initial_pin.")
                if return_message:
                    return_message = f"{return_message}\n{message}"
                else:
                    return_message = message
        if return_message:
            return callback.ok(return_message)
        return callback.ok()

    @check_acls(['view_all:secret'])
    def show_secret(
        self,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Show object secret. """
        if run_policies:
            try:
                self.run_policies("show_secret",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        pin = None
        if self.mode == "mode2":
            pin = callback.askpass(_("Please enter PIN: "))
            if pin is None:
                msg = _("Cannot show secret without PIN.")
                return callback.error(msg)
            if len(pin) != self.pin_len:
                msg = _("Invalid PIN.")
                return callback.error(msg)

        token_secret = self.get_secret(pin=pin,
                                    encoding=self.secret_encoding,
                                    callback=callback)
        callback.send(token_secret)

        return callback.ok()

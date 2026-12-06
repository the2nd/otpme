# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import hmac
from typing import Union

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {name}")
        msg = msg.format(name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import oid
from otpme.lib import config
from otpme.lib.otpme_acl import denied_msg
from otpme.lib import backend
from otpme.lib import otpme_acl
from otpme.lib.audit import audit_log
from otpme.lib.changelog import object_changelog
from otpme.lib.locking import object_lock
from otpme.lib.classes.token import Token
from otpme.lib.otpme_acl import check_acls
from otpme.lib.job.callback import JobCallback
from otpme.lib.typing import match_class_typing
from otpme.lib.protocols.utils import register_commands

from otpme.lib.classes.token \
            import get_acls \
            as _get_acls
from otpme.lib.classes.token \
            import get_value_acls \
            as _get_value_acls
from otpme.lib.classes.token \
            import get_default_acls \
            as _get_default_acls
from otpme.lib.classes.token \
            import get_recursive_default_acls \
            as _get_recursive_default_acls

from otpme.lib.exceptions import *

logger = config.logger

default_callback = config.get_callback()

read_acls =  []
write_acls =  [
            "generate",
            "upgrade_pass_hash",
        ]

read_value_acls = {
                "view"      : [
                            "mschap",
                            # The second factor token: the methods
                            # around it ask for these and none of them
                            # was in a list, so only an admin could
                            # see it or change it.
                            "2ftoken",
                            "2ftoken_status",
                            "nt_hash",
                            "auth_script",
                            "offline_status",
                            "offline_expiry",
                            "offline_unused_expiry",
                            "session_keep",
                            "sso_deploy",
                            # The password we made up, shown once,
                            # when the token is added.
                            "initial_secret",
                            ],
        }

write_value_acls = {
                "edit"      : [
                            "password",
                            "auth_script",
                            "2ftoken",
                            "offline_expiry",
                            "offline_unused_expiry",
                            ],
                "enable"    : [
                            "auth_script",
                            "offline",
                            "session_keep",
                            "mschap",
                            "2ftoken",
                            "sso_deploy",
                            ],
                "disable"   : [
                            "auth_script",
                            "offline",
                            "session_keep",
                            "mschap",
                            "2ftoken",
                            "sso_deploy",
                            ],
                "remove"  : [
                            "nt_hash",
                            ],
                "generate"  : [
                            "mschap",
                            ],
                }

default_acls = []

recursive_default_acls = []

commands = {
    'add'   : {
            'default'    : {
                'missing'    : {
                    'method'            : 'add',
                    'oargs'             : ['enable_mschap'],
                    'job_type'          : 'process',
                    },
                'exists'    : {
                    'method'            : 'add',
                    'oargs'              : ['enable_mschap'],
                    'job_type'          : 'process',
                    },
                },
            },
    'password'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_password',
                    'oargs'             : ['auto_password', 'password', 'weak_password'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'upgrade_pass_hash'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'upgrade_pass_hash',
                    'oargs'             : ['hash_type', 'hash_args'],
                    'job_type'          : 'process',
                    },
                },
            },
    'test'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'test',
                    'oargs'             : ['password'],
                    'job_type'          : 'process',
                    },
                },
            },
    '2f_token'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_2f_token',
                    'args'              : ['second_factor_token'],
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_2f'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_2f_token',
                    'job_type'          : 'process',
                    },
                },
            },
    'disable_2f'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_2f_token',
                    'job_type'          : 'process',
                    },
                },
            },
    'enable_sso_deploy'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_sso_deploy',
                    'oargs'             : ['deploy_token_type'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'disable_sso_deploy'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_sso_deploy',
                    'job_type'          : 'thread',
                    },
                },
            },
    'enable_mschap'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'enable_mschap',
                    'job_type'          : 'thread',
                    },
                },
            },
    'disable_mschap'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'disable_mschap',
                    'job_type'          : 'thread',
                    },
                },
            },
    'gen_mschap'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'gen_mschap',
                    'job_type'          : 'thread',
                    },
                },
            },
    'remove_nt_hash'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'remove_nt_hash',
                    'job_type'          : 'thread',
                    },
                },
            },
    }

def get_acls(split=False, **kwargs):
    """ Get all supported object ACLs """
    if split:
        otpme_token_read_acls, \
        otpme_token_write_acls = _get_acls(split=split, **kwargs)
        _read_acls = otpme_acl.merge_acls(read_acls, otpme_token_read_acls)
        _write_acls = otpme_acl.merge_acls(write_acls, otpme_token_write_acls)
        return _read_acls, _write_acls
    otpme_token_acls = _get_acls(**kwargs)
    _acls = otpme_acl.merge_acls(read_acls, write_acls)
    _acls = otpme_acl.merge_acls(_acls, otpme_token_acls)
    return _acls

def get_value_acls(split=False, **kwargs):
    """ Get all supported object value ACLs """
    if split:
        otpme_token_read_value_acls, \
        otpme_token_write_value_acls = _get_value_acls(split=split, **kwargs)
        _read_value_acls = otpme_acl.merge_value_acls(read_value_acls,
                                                    otpme_token_read_value_acls)
        _write_value__acls = otpme_acl.merge_value_acls(write_value_acls,
                                                        otpme_token_write_value_acls)
        return _read_value_acls, _write_value__acls
    otpme_token_value_acls = _get_value_acls(**kwargs)
    _acls = otpme_acl.merge_value_acls(read_value_acls, write_value_acls)
    _acls = otpme_acl.merge_value_acls(_acls, otpme_token_value_acls)
    return _acls

def get_default_acls():
    """ Get all supported object default ACLs """
    token_default_acls = _get_default_acls()
    _acls = otpme_acl.merge_acls(default_acls, token_default_acls)
    return _acls

def get_recursive_default_acls():
    """ Get all supported object recursive default ACLs """
    token_recursive_default_acls = _get_recursive_default_acls()
    _acls = otpme_acl.merge_acls(recursive_default_acls,
                                token_recursive_default_acls)
    return _acls

REGISTER_BEFORE = []
REGISTER_AFTER = ["otpme.lib.encryption.argon2"]

def register():
    """ Register object. """
    register_hooks()
    register_token_type()
    # The second factor is checked where the login happens, which is the
    # home site of the user, and read off the token there. The ssh token
    # sets both as well.
    config.register_index_attribute("second_factor_token", sync=[],
                                    object_types=["token"])
    config.register_index_attribute("second_factor_token_enabled", sync=[],
                                    object_types=["token"])
    register_config_parameters()
    register_commands("token",
                    commands,
                    sub_type="password",
                    sub_type_attribute="token_type")

def register_hooks():
    config.register_auth_on_action_hook("token", "gen_mschap")
    config.register_auth_on_action_hook("token", "resync")
    config.register_auth_on_action_hook("token", "change_2f_token")
    config.register_auth_on_action_hook("token", "enable_2f_token")
    config.register_auth_on_action_hook("token", "disable_2f_token")
    config.register_auth_on_action_hook("token", "show_config_parameters")

def register_token_type():
    """ Register token type. """
    config.register_sub_object_type("token", "password", version=1)

def register_config_parameters():
    """ Registger config parameters. """
    # Default length of static passwords.
    object_types = [
                        'site',
                        'unit',
                        'user',
                    ]
    # Allow to rename default token?
    config.register_config_parameter(name="default_static_pass_len",
                                    ctype=int,
                                    default_value=10,
                                    object_types=object_types)

@match_class_typing
class PasswordToken(Token):
    """ Class for static password 'tokens'. """
    def __init__(
        self,
        object_id: Union[oid.OTPmeOid,None]=None,
        user: Union[str,None]=None,
        name: Union[str,None]=None,
        realm: Union[str,None]=None,
        site: Union[str,None]=None,
        path: Union[str,None]=None,
        **kwargs,
        ):

        # Call parent class init.
        super().__init__(object_id=object_id,
                                            realm=realm,
                                            site=site,
                                            user=user,
                                            name=name,
                                            path=path,
                                            **kwargs)

        self._acls = get_acls()
        self._value_acls = get_value_acls()
        self._default_acls = get_default_acls()
        self._recursive_default_acls = get_recursive_default_acls()
        # Set token type.
        self.token_type = "password"
        # Set password type.
        self.pass_type = "static"
        # A reusable secret somebody can work towards, which is what
        # counting is for.
        self.count_fails = True
        # Set default values.
        self.password_hash = None
        self.need_password = True
        self.send_password = True
        self.auth_script_enabled = False
        self.allow_offline = False
        self.offline_expiry = 0
        self.offline_unused_expiry = 0
        self.keep_session = False
        self.mschap_enabled = False
        self.offline_pinnable = True
        self.support_dot1x = True
        # A password verifies for whoever presents it.
        self.support_links = True
        self.sso_deploy = False
        # Hardware tokens that we can handle (e.g. on otpme-token deploy)
        # FIXME: implement deployment of yubikey in static mode (e.g. password via usb keyboard presses)
        self.supported_hardware_tokens = [ 'yubikey-static' ]
        # Valid token pass types that could be used as a second factor.
        self.valid_2f_pass_types = [ 'otp', 'smartcard' ]

    def _get_object_config(self):
        """ Merge token config with config from parent class. """
        token_config = {
            'PASSWORD_HASH'             : {
                                            'var_name'      : 'password_hash',
                                            'type'          : str,
                                            'required'      : False,
                                            'encryption'    : config.disk_encryption,
                                        },

            'PASSWORD_HASH_PARAMS'      : {
                                            'var_name'      : 'password_hash_params',
                                            'type'          : list,
                                        },

            'NT_HASH'                   : {
                                            'var_name'      : 'nt_hash',
                                            'type'          : str,
                                            'required'      : False,
                                            'encryption'    : config.disk_encryption,
                                        },

            'MSCHAP_ENABLED'            : {
                                            'var_name'      : 'mschap_enabled',
                                            'type'          : bool,
                                            'required'      : False,
                                        },

            'SECOND_FACTOR_TOKEN'       : {
                                            'var_name'      : 'second_factor_token',
                                            'type'          : 'uuid',
                                            'required'      : False,
                                        },

            'SECOND_FACTOR_TOKEN_ENABLED': {
                                            'var_name'      : 'second_factor_token_enabled',
                                            'type'          : bool,
                                            'required'      : False,
                                        },
            }

        # Use parent class method to merge token configs.
        return Token._get_object_config(self, token_config=token_config)

    def _get_token_data_attrs(self):
        """ Attributes copied by dump/set_token_data. """
        return [
                'password_hash',
                'password_hash_params',
                'nt_hash',
                ]

    def set_variables(self):
        """ Set instance variables. """
        # Run parent class method that may override default values with those
        # read from config.
        Token.set_variables(self)

    def get_offline_data(self):
        offline_data = {
                        'password_hash' : self.password_hash,
                    }
        return offline_data

    def get_offline_config(self, second_factor_usage: bool=False):
        """ Get offline config of token. (e.g. without PIN). """
        offline_config = self.object_config.copy()
        need_encryption = True
        offline_config['NEED_OFFLINE_ENCRYPTION'] = need_encryption
        return offline_config

    @check_acls(['edit:2ftoken'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("change second factor token to {second_factor_token}")
    def change_2f_token(
        self,
        second_factor_token: str,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change token second factor token. """
        msg = _("Change second factor token of token '{token_path}' to '{second_factor_token}'?: ")
        msg = msg.format(token_path=self.rel_path,
                        second_factor_token=second_factor_token)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_2f_token",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()
        if second_factor_token == "":
            self.second_factor_token = None
        else:
            # Get user instance of token owner.
            user = backend.get_object(object_type="user", uuid=self.owner_uuid)
            # Get token instance of 2f_token by name.
            sftoken = user.token(second_factor_token)
            if not sftoken:
                msg = _("Token '{token}' does not exist.")
                msg = msg.format(token=second_factor_token)
                return callback.error(msg)
            if not sftoken.pass_type in self.valid_2f_pass_types:
                msg = _("Token '{path}' is not a valid second factor token.")
                msg = msg.format(path=sftoken.rel_path)
                return callback.error(msg)

            # Set 2f_token.
            self.second_factor_token = sftoken.uuid

        self.update_index('second_factor_token', self.second_factor_token)

        return self._cache(callback=callback)

    @check_acls(['enable:2ftoken'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable second factor token")
    def enable_2f_token(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable the second factor token. """
        if self.second_factor_token_enabled:
            return callback.error(_("Second factor token already enabled."))

        if not self.second_factor_token:
            return callback.error(_("No second factor token configured."))

        # Check if second factor token is available.
        try:
            self.get_sftoken(callback=callback)
        except Exception as e:
            msg = _("Unable to enable second factor token: {error}")
            msg = msg.format(error=e)
            return callback.error(msg)

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_2f_token",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        msg = _("Enable second factor token?: ")
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        self.second_factor_token_enabled = True
        self.update_index('second_factor_token_enabled', True)
        return self._cache(callback=callback)

    @check_acls(['disable:2ftoken'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable second factor token")
    def disable_2f_token(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable the second factor token. """
        if not self.second_factor_token_enabled:
            return callback.error(_("Second factor token already disabled."))

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_2f_token",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        msg = _("Disable second factor token?: ")
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        self.second_factor_token_enabled = False
        self.update_index('second_factor_token_enabled', False)
        return self._cache(callback=callback)

    @object_lock(full_lock=True)
    def resync(self, callback: JobCallback=default_callback, **kwargs):
        """ Wrapper method to call resync() of 2ftoken. """
        try:
            sftoken = self.get_sftoken()
        except Exception as e:
            msg = _("Error loading second factor token: {error}")
            msg = msg.format(error=e)
            return callback.error(msg)
        return sftoken.resync(callback=callback, **kwargs)

    @check_acls(['test'])
    def test(
        self,
        password: Union[str,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Test if the given password/OTP can be verified by this token. """
        ok_message = _("Token verified successful: {path}")
        ok_message = ok_message.format(path=self.rel_path)
        error_message = _("Password verification failed.")

        pass_prompt = _("Password: ")
        ignore_2f_token = False
        # Check if a second factor token is enabled.
        if self.second_factor_token_enabled:
            try:
                sftoken = self.get_sftoken()
            except Exception as e:
                msg = _("Error loading second factor token: {error}")
                msg = msg.format(error=e)
                return callback.error(msg)

            if sftoken.pass_type == "otp":
                pass_prompt = _("Password+OTP: ")
            if sftoken.pass_type == "smartcard":
                ignore_2f_token = True

        # Get password from user.
        if not password:
            password = callback.askpass(pass_prompt)

        if not password:
            return callback.error(_("Unable to get password."))

        # Verify smartcard token before password to prevent brute force attacks.
        verify_status = False
        verify_password = True
        if self.second_factor_token_enabled and sftoken.pass_type == "smartcard":
            # Part of testing this token, whose ACL was asked above.
            if not sftoken.test(verify_acls=False, callback=callback):
                verify_password = False

        # Verify password only if U2F token was verified successful.
        if verify_password:
            verify_status = self.verify_static(password=str(password),
                                        ignore_2f_token=ignore_2f_token,
                                        **kwargs)
        if not verify_status:
            return callback.error(error_message)

        return callback.ok(ok_message)

    def verify_dot1x(self, **kwargs):
        """ Call default verify method. """
        return self.verify(**kwargs)

    def verify(self, auth_type: str, **kwargs):
        """ Call default verify method. """
        if auth_type == "mschap":
            return self.verify_mschap_static(**kwargs)
        return self.verify_static(**kwargs)

    def verify_static(
        self,
        password: str,
        password_hash: Union[str,None]=None,
        smartcard_data: Union[dict,None]=None,
        ignore_2f_token: bool=False,
        session_uuid: Union[str,None]=None,
        **kwargs,
        ):
        """ Verify given password against 'password' token. """
        log_used_otp_warning = False

        if not isinstance(password, str):
            msg = _("'password' needs to be of type str()")
            raise OTPmeException(msg)

        if not self.password_hash:
            return False

        # Verify second factor token if enabled.
        if not ignore_2f_token and self.second_factor_token_enabled:
            try:
                sftoken = self.get_sftoken()
            except Exception as e:
                log_msg = _("Error loading second factor token: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                logger.critical(log_msg)
                return None

            log_msg = _("Verifying second factor token: {path}", log=True)[1]
            log_msg = log_msg.format(path=sftoken.rel_path)
            logger.debug(log_msg)

            if sftoken.pass_type == "otp":
                log_used_otp_warning = True
                # FIXME: maybe we will add a policy for this later.
                # Check if token PIN is mandatory. By default we dont want a
                # user to type in the token PIN when used as second factor
                # token.
                if sftoken.pin_mandatory:
                    verify_pin = True
                    otp_includes_pin = True
                    cutoff_len = sftoken.pin_len + sftoken.otp_len
                else:
                    verify_pin = False
                    otp_includes_pin = False
                    cutoff_len = sftoken.otp_len

                # Cut off OTP from password.
                otp = password[-cutoff_len:]
                password = password[:-cutoff_len]

                # Create new password hash after OTP cutoff.
                password_hash = self.gen_password_hash(password)
                # Verify OTP with second factor token (and add to list of used
                # OTPs) _BEFORE_ static password is checked to prevent brute
                # force attacks with stolen OTP!
                if not sftoken.verify_otp(otp,
                                        otp_includes_pin=otp_includes_pin,
                                        session_uuid=session_uuid,
                                        verify_pin=verify_pin,
                                        sft=True):
                    return None

            elif sftoken.pass_type == "smartcard":
                if not smartcard_data:
                    log_msg = _("Missing smartcard authentication data to verify second factor token: {sftoken}", log=True)[1]
                    log_msg = log_msg.format(sftoken=sftoken)
                    logger.warning(log_msg)
                    return None
                if not sftoken.verify(smartcard_data):
                    return None

            log_msg = _("Second factor token verified successful: {path}", log=True)[1]
            log_msg = log_msg.format(path=sftoken.rel_path)
            logger.debug(log_msg)

        # Create password hash if none was given.
        if not password_hash:
            # Show some debug info in offline mode.
            quiet = True
            if self.offline:
                quiet = False
            password_hash = self.gen_password_hash(password, quiet=quiet)

        # Verify password hash.
        if hmac.compare_digest(password_hash, self.password_hash):
            return True

        if log_used_otp_warning:
            log_msg = _("Added used OTP on failed password verify to prevent brute force attacks.", log=True)[1]
            logger.info(log_msg)

        # Default should be None -> Token hash does not match request.
        return None

        # This point should never be reached.
        msg = _("WARNING: You may have hit a BUG of Token().verify_static().")
        raise Exception(msg)

    @check_acls(['generate:mschap'])
    def gen_mschap(
        self,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Generate MSCHAP challenge response stuff for testing. """
        if not self.nt_hash:
            msg = _("Missing NT HASH.")
            return callback.error(msg)
        if run_policies:
            try:
                self.run_policies("gen_mschap",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()
        # Use parent function to return MSCHAP stuff.
        return Token._gen_mschap(self,
                                password_hash=self.nt_hash,
                                callback=callback)

    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log(ignore_args=['password'])
    @object_changelog("add")
    def _add(
        self,
        password: Union[str,None]=None,
        enable_mschap: bool=False,
        force: bool=False,
        weak_password: bool=False,
        verify_acls: bool=False,
        no_token_infos: bool=False,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add a token. """
        if enable_mschap:
            self.enable_mschap(force=True,
                            quiet=True,
                            verify_acls=verify_acls,
                            callback=callback)

        if password is None:
            new_pass = self.gen_password()
        else:
            new_pass = password

        # Set password. Adding the token is the confirmed action, so the
        # password must not ask again.
        if not self.change_password(password=new_pass,
                            force=True,
                            weak_password=weak_password,
                            verify_acls=False,
                            callback=callback):
            return callback.error()

        if _caller == "API":
            return new_pass

        # Like the other token types (oath.py): nothing about the token
        # with no_token_infos.
        if no_token_infos:
            return callback.ok()

        return_message = ""
        if not enable_mschap:
            return_message = _("NOTE: You may want to add a second factor token (e.g. OTP token) to improve security.")

        # A password we made up is shown to who may see it now, when the
        # token is made. Nobody can see it later, only its hash is kept.
        # A given password the creator knows already: it is not printed
        # back to the screen.
        token_pass_msg = None
        if password is None:
            if self.verify_acl("view_all:initial_secret"):
                token_pass_msg = _("Token password: {password}")
                token_pass_msg = token_pass_msg.format(password=new_pass)
            else:
                token_pass_msg = _("Token password not shown. This needs the ACL view:initial_secret.")
        if token_pass_msg:
            if return_message:
                return_message = f"{return_message}\n{token_pass_msg}"
            else:
                return_message = token_pass_msg

        return callback.ok(return_message)

    def show_config(self, callback: JobCallback=default_callback, **kwargs):
        """ Show token config. """
        if not self.verify_acl("view_public:object"):
            msg = denied_msg(self, "view_public:object")
            return callback.error(msg, exception=PermissionDenied)

        lines = []

        second_factor_token_name = ""
        if self.verify_acl("view:2ftoken"):
            # Get 2f token instance:
            if self.second_factor_token:
                try:
                    sftoken = self.get_sftoken()
                    second_factor_token_name = sftoken.name
                except Exception as e:
                    msg = _("Error loading second factor token: {error}")
                    msg = msg.format(error=e)
                    callback.send(msg)
        lines.append(f'SECOND_FACTOR_TOKEN="{second_factor_token_name}"')

        second_factor_token_enabled = ""
        if self.verify_acl("view:2ftoken_status"):
            second_factor_token_enabled = self.second_factor_token_enabled
        lines.append(f'SECOND_FACTOR_TOKEN_ENABLED="{second_factor_token_enabled}"')

        return Token.show_config(self,
                                config_lines=lines,
                                callback=callback,
                                **kwargs)

    def show(self, **kwargs):
        """ Show token details. """
        #if not self.verify_acl("view_public:object"):
        #    msg = ("Permission denied.")
        #    return callback.error(msg, exception=PermissionDenied)
        return self.show_config(**kwargs)

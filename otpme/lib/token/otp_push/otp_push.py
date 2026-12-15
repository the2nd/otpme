# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import hmac
import time
import hashlib
import secrets
from typing import List
from typing import Union

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import oid
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib.otpme_acl import denied_msg
from otpme.lib import backend
from otpme.lib import otpme_acl
from otpme.lib import multiprocessing
from otpme.lib.encryption import fernet
from otpme.lib.audit import audit_log
from otpme.lib.changelog import object_changelog
from otpme.lib.classes.token import Token
from otpme.lib.locking import object_lock
from otpme.lib.cluster_lock import ClusterLock
from otpme.lib.otpme_acl import check_acls
from otpme.lib.job.callback import JobCallback
from otpme.lib.daemon.scriptd import run_script
from otpme.lib.typing import match_class_typing
from otpme.lib.daemon.clusterd import add_cluster_state
from otpme.lib.daemon.clusterd import cluster_sync_state_delete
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

# How long a login may hold the lock of the token, in seconds: at most
# two state syncs of STATE_SYNC_TIMEOUT. Also how long a token waits
# after a node died holding it.
LOCK_TTL = 15
# The shared dict of the OTPs sent, see clusterd.SUPPORTED_STATE_DICTS.
STATE_DICT = "otp_push_states"
STATE_SYNC_TIMEOUT = 5
# What verify_push() gives for the push password alone.
PUSH = "push"
OTP_LEN = 6
# How long an OTP is good for, and how many wrong ones it takes.
OTP_LIFETIME = 300
MAX_TRIES = 3
# How many push IDs an OTP has, the oldest goes.
MAX_PUSH_IDS = 5
# For the OTP of an enrollment, in place of an access group: no login
# takes it, an access group has an UUID.
ENROLL_GROUP = "enroll"
# No other OTP is sent within this time.
RESEND_WAIT = 60
SCRIPT_TIMEOUT = 20
DEFAULT_MAX_PER_HOUR = 5
PUSH_MAIL = "mail"
PUSH_SMS = "sms"
CUSTOM_TARGET = "custom"
# The targets a type has, and the attribute of the user each one is. The
# first one is for a token that has none. CUSTOM_TARGET is the address
# the token has itself.
PUSH_TARGETS = {
                PUSH_MAIL   : {
                            'mail'          : 'mail',
                            'recovery_mail' : 'otpmeRecoveryMail',
                            },
                PUSH_SMS    : {
                            'mobile'        : 'mobile',
                            },
                }
# The parameter that takes the choice of the target away.
ATTRIBUTE_PARAMETERS = {
                PUSH_MAIL   : 'push_token_mail_attribute',
                PUSH_SMS    : 'push_token_phone_attribute',
                }
# What a site has that is not upgraded yet.
DEFAULT_PUSH_TYPES = ("mail",)
# The OTP goes into the environment, arguments can be seen by anybody.
SECRET_API_PARAMETERS = ("push_token_api_key", "push_token_api_password")
# The variable the script gets each of them in.
API_ENVIRONMENT = {
                'push_token_api_url'        : 'API_URL',
                'push_token_api_username'   : 'API_USERNAME',
                'push_token_api_key'        : 'API_KEY',
                'push_token_api_password'   : 'API_PASSWORD',
                }
# The same for the SMTP relay, see Site (smtp_relay_*).
SMTP_ENVIRONMENT = {
                'push_token_mail_from'      : 'MAIL_FROM',
                'smtp_relay_server'         : 'SMTP_SERVER',
                'smtp_relay_port'           : 'SMTP_PORT',
                'smtp_relay_starttls'       : 'SMTP_STARTTLS',
                'smtp_relay_auth'           : 'SMTP_AUTH',
                }
SMTP_AUTH_ENVIRONMENT = {
                'smtp_relay_username'       : 'SMTP_USERNAME',
                'smtp_relay_password'       : 'SMTP_PASSWORD',
                }
DEFAULT_SCRIPT_OPTIONS = ('%USERNAME', '%PHONE_NUMBER', '%MAIL', '[OTP]')
# What the options of the script of default_otp_push_script may be. It
# gets the access data of the gateway, so it sends to the addresses
# OTPme gives it and to no other.
DEFAULT_SCRIPT_PLACEHOLDERS = ('%USERNAME', '%PHONE_NUMBER', '%MAIL',
                            '[USERNAME]', '[PHONE_NUMBER]', '[MAIL]',
                            '[OTP]')

def check_script_options(options, default_script=False):
    """ Why the push script must not be called with <options>, or None.

    %OTP never: an argument can be seen by every user of the node.
    script.run() takes the names in any case. For the script of
    default_otp_push_script (<default_script>) only the placeholders: a
    word of its own would be an address of its own, see
    DEFAULT_SCRIPT_PLACEHOLDERS. """
    for option in options or []:
        if option.upper() == "%OTP":
            return _("The OTP must not be an argument, every user of the node can see those. Use [OTP].")
    if not default_script:
        return None
    for option in options or []:
        if option.upper() not in DEFAULT_SCRIPT_PLACEHOLDERS:
            msg = _("The script of default_otp_push_script takes only these options: {placeholders}: {option}")
            msg = msg.format(placeholders=" ".join(DEFAULT_SCRIPT_PLACEHOLDERS),
                            option=option)
            return msg
    return None

read_acls =  []
write_acls =  []

read_value_acls = {
                "view"      : [
                            "push_script",
                            "push_target",
                            "push_address",
                            "auth_script",
                            # The password we made up, shown once,
                            # when the token is added.
                            "initial_secret",
                            ],
            }

write_value_acls = {
                "edit"      : [
                            "password",
                            "push_script",
                            "push_target",
                            "auth_script",
                            ],
                "enable"    : [
                            "auth_script",
                            ],
                "disable"   : [
                            "auth_script",
                            ],
}

default_acls = []

recursive_default_acls = []

commands = {
    'password'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_password',
                    'oargs'             : ['auto_password', 'password', 'weak_password'],
                    'job_type'          : 'process',
                    },
                },
            },
    'test'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'test',
                    'job_type'          : 'process',
                    },
                },
            },
    'push_script'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_push_script',
                    'args'              : ['push_script'],
                'oargs'             : ['script_options'],
                    'job_type'          : 'process',
                    },
                },
            },
    'push_target'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'change_push_target',
                    'args'              : ['push_type'],
                    'oargs'             : ['push_target', 'push_address'],
                    'job_type'          : 'process',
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
REGISTER_AFTER = ["otpme.lib.classes.script"]

def register():
    """ Register object. """
    register_hooks()
    register_token_type()
    register_config_params()
    # The script that pushes the OTP out. Run where the login is
    # answered, which is the home site of the user, and read off the
    # token rather than searched for.
    config.register_index_attribute('push_script', sync=[],
                                    object_types=["token"])
    register_commands("token",
                    commands,
                    sub_type="otp_push",
                    sub_type_attribute="token_type")

def register_hooks():
    config.register_auth_on_action_hook("token", "change_push_script")
    config.register_auth_on_action_hook("token", "change_push_target")
    config.register_auth_on_action_hook("token", "show_config_parameters")

def register_token_type():
    """ Register token type. """
    config.register_sub_object_type("token", "otp_push", version=1)

def gen_push_id(state_id):
    """ A push ID and what the state keeps of it. """
    secret = stuff.gen_secret(len=32)
    state_hash = state_id.split(":", 1)[1]
    return f"{state_hash}.{secret}", stuff.gen_sha256(secret)

def get_push_state(push_id):
    """ The state of an OTP by its push ID. None if it is not (or no
    longer) there, or if the push ID is not one of it. """
    if not isinstance(push_id, str):
        return None
    state_hash, _sep, secret = push_id.partition(".")
    if not state_hash or not secret:
        return None
    try:
        state = multiprocessing.otp_push_states.get(f"{STATE_DICT}:{state_hash}")
    except KeyError:
        return None
    # The state of the limit has none, nor has a spent one.
    push_ids = state.get('push_ids')
    if not push_ids or time.time() >= state['otp_expires']:
        return None
    secret_hash = stuff.gen_sha256(secret)
    if not any(hmac.compare_digest(secret_hash, x) for x in push_ids):
        return None
    return state

def seal_api_secret(secret):
    """ Encrypt a secret for the nodes of our site.

    With the key of the site, which all its nodes have, and not with the
    disk master key, which every node has its own of. RSA takes about 190
    bytes and an API key may be longer, so RSA is for the key of it. """
    my_site = backend.get_object(object_type="site",
                                uuid=config.site_uuid)
    secret_key = fernet.gen_key()
    sealed_key = my_site._key.encrypt(cleartext=secret_key,
                                    algorithm="SHA256",
                                    cipher='PKCS1_OAEP')
    sealed_secret = fernet.encrypt(secret_key, secret)
    return f"{sealed_key.hex()}:{sealed_secret}"

def open_api_secret(sealed):
    """ Decrypt what seal_api_secret() gave. """
    my_site = backend.get_object(object_type="site",
                                uuid=config.site_uuid)
    sealed_key, sealed_secret = sealed.split(":", 1)
    secret_key = my_site._key.decrypt(ciphertext=bytes.fromhex(sealed_key),
                                    algorithm="SHA256",
                                    cipher='PKCS1_OAEP')
    return fernet.decrypt(secret_key, sealed_secret)

def api_secret_setter(secret, **kwargs):
    try:
        return seal_api_secret(str(secret))
    except Exception as e:
        # The secret must not get into the message.
        msg = _("Failed to encrypt value: {error}")
        msg = msg.format(error=type(e).__name__)
        raise OTPmeException(msg) from None

def api_secret_getter(secret, **kwargs):
    """ Nobody gets to see it, only the script does. """
    return "<hidden>"

def split_values(values):
    """ The values of a list parameter, as "a,b" or as a list. """
    if isinstance(values, str):
        values = values.split(",")
    if not isinstance(values, list):
        msg = _("Need a list.")
        raise ValueError(msg)
    values = [str(x).strip() for x in values]
    return [x for x in values if x]

def push_types_setter(push_types, **kwargs):
    push_types = split_values(push_types)
    for push_type in push_types:
        if push_type not in PUSH_TARGETS:
            msg = _("Invalid push type: {push_type}")
            msg = msg.format(push_type=push_type)
            raise ValueError(msg)
    return push_types

def phone_prefixes_setter(prefixes, **kwargs):
    prefixes = split_values(prefixes)
    for prefix in prefixes:
        digits = prefix[1:]
        if prefix[0] != "+" or not (digits.isascii() and digits.isdigit()):
            msg = _("Invalid phone prefix, needs to be like +49: {prefix}")
            msg = msg.format(prefix=prefix)
            raise ValueError(msg)
    return prefixes

def country_code_setter(country_code, **kwargs):
    digits = country_code[1:]
    if country_code[:1] != "+" or not (digits.isascii() and digits.isdigit()) \
    or digits[:1] == "0" or not 1 <= len(digits) <= 3:
        msg = _("Invalid country code, needs to be like +49: {country_code}")
        msg = msg.format(country_code=country_code)
        raise ValueError(msg)
    return country_code

def check_push_address(push_type, address, country_code=None):
    """ A mail address or phone number somebody gave us, as it is stored.
    ValueError if it is none.

    A phone number as +<country code><number>, the one form the prefixes
    can be compared with. 0049... is +49..., and 0163... is a number of
    <country_code> (push_token_phone_country_code). Without one there
    is no telling which country 0163... is in. """
    address = address.strip()
    if push_type == PUSH_MAIL:
        # One address: a list would have the OTP sent to all of them.
        if stuff.is_email(address) \
        and not any(x in ",;<>\"" or not x.isprintable() for x in address):
            return address
        msg = _("Invalid mail address.")
        raise ValueError(msg)
    for x in " -/()":
        address = address.replace(x, "")
    if address.startswith("00"):
        address = f"+{address[2:]}"
    elif address.startswith("0"):
        if not country_code:
            msg = _("Please give the phone number with the country code, like +491701234567.")
            raise ValueError(msg)
        address = f"{country_code}{address[1:]}"
    digits = address[1:]
    if address[:1] == "+" and digits.isascii() and digits.isdigit() \
    and digits[0] != "0" and 7 <= len(digits) <= 15:
        return address
    msg = _("Invalid phone number, needs to be like +491701234567.")
    raise ValueError(msg)

def check_phone_allowed(number, config_object, need_prefixes=True):
    """ ValueError if the SMS must not go to <number>, as
    check_push_address() gives it, for a user who chose it.

    push_token_phone_prefixes is what it has to start with, and
    push_token_phone_blocked_prefixes what it must not start with: the
    costly numbers of a country that is allowed. A list of the numbers
    that cost would never be complete, a list of the ones allowed is.
    Without prefixes no number is allowed, unless not <need_prefixes>:
    the administrator let the user edit the attribute. <config_object>
    is the token or the user the parameters are of. """
    blocked = config_object.get_config_parameter("push_token_phone_blocked_prefixes")
    if number.startswith(tuple(blocked or ())):
        msg = _("Phone number not allowed (push_token_phone_blocked_prefixes).")
        raise ValueError(msg)
    prefixes = config_object.get_config_parameter("push_token_phone_prefixes")
    if not prefixes and not need_prefixes:
        return
    if not number.startswith(tuple(prefixes or ())):
        msg = _("Phone number not allowed (push_token_phone_prefixes).")
        raise ValueError(msg)

def mask_address(address):
    """ An address as the portal shows it: enough to know it again. """
    name, sep, domain = address.partition("@")
    if sep:
        return f"{name[:1]}***@{domain}"
    return f"{address[:3]}***{address[-2:]}"

def get_push_options(user):
    """ How a user may have the OTP sent: (type, target, masked address)
    each. Only what the user has an address for, as without one no OTP
    is sent. The target is None where it is not to be chosen, and the
    address is None for an own one. """
    push_types = user.get_config_parameter("push_token_types")
    if push_types is None:
        push_types = DEFAULT_PUSH_TYPES
    options = []
    for push_type, targets in PUSH_TARGETS.items():
        if push_type not in push_types:
            continue
        attribute = user.get_config_parameter(ATTRIBUTE_PARAMETERS[push_type])
        choices = {None: attribute} if attribute else targets
        for target, x_attribute in choices.items():
            address = user.get_attribute(x_attribute)
            if address:
                options.append((push_type, target, mask_address(address[0])))
        if attribute:
            continue
        if not user.get_config_parameter("push_token_custom_address"):
            continue
        # Without a prefix no number is allowed.
        if push_type == PUSH_SMS \
        and not user.get_config_parameter("push_token_phone_prefixes"):
            continue
        options.append((push_type, CUSTOM_TARGET, None))
    return options

def register_config_params():
    """ Register config params. """
    object_types = [
                    'site',
                    'unit',
                    'user',
                ]
    # Default OTP push password length.
    config.register_config_parameter(name="otp_push_default_pass_len",
                                    ctype=int,
                                    default_value=6,
                                    object_types=object_types)
    # How many OTPs a token sends within an hour, 0 for no limit. The
    # push password is not counted as a failed login, so without it a
    # program that has it stored would have OTPs sent without end.
    config.register_config_parameter(name="otp_push_max_per_hour",
                                    ctype=int,
                                    default_value=DEFAULT_MAX_PER_HOUR,
                                    object_types=object_types + ['token'])
    # How an OTP may be sent.
    config.register_config_parameter(name="push_token_types",
                                    ctype=list,
                                    setter=push_types_setter,
                                    default_value=list(DEFAULT_PUSH_TYPES),
                                    object_types=object_types + ['token'])
    # The attribute of the user every OTP goes to. No default: the target
    # of the token does not count with one.
    for name in ATTRIBUTE_PARAMETERS.values():
        config.register_config_parameter(name=name,
                                        ctype=str,
                                        object_types=object_types + ['token'])
    # An address of its own in the token, and the numbers that may be in
    # there: whoever may choose one could choose one that costs. Not on
    # the token, its owner may have rights there.
    config.register_config_parameter(name="push_token_custom_address",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=object_types)
    config.register_config_parameter(name="push_token_phone_prefixes",
                                    ctype=list,
                                    setter=phone_prefixes_setter,
                                    default_value=[],
                                    allow_empty=True,
                                    object_types=object_types)
    # The costly numbers among those, see check_phone_allowed().
    config.register_config_parameter(name="push_token_phone_blocked_prefixes",
                                    ctype=list,
                                    setter=phone_prefixes_setter,
                                    default_value=[],
                                    allow_empty=True,
                                    object_types=object_types)
    # What a number without one is in, 0163... No default: OTPme does
    # not know which country it is in.
    config.register_config_parameter(name="push_token_phone_country_code",
                                    ctype=str,
                                    setter=country_code_setter,
                                    object_types=object_types)
    # Default push script to add to new users.
    object_types = [
                    'site',
                    'unit',
                ]
    # The script that gets the access data, and the access data. On a
    # user too: a test user may get a script and a gateway of its own,
    # without a unit of its own. admin_only all the same.
    api_object_types = object_types + ['user']
    def script_setter(script_path, **kwargs):
        result = backend.search(object_type="script",
                                attribute="rel_path",
                                value=script_path,
                                return_type="uuid")
        if not result:
            msg = _("Unknown script: {script_path}")
            msg = msg.format(script_path=script_path)
            raise UnknownObject(msg)
        script_uuid = result[0]
        return script_uuid
    def script_getter(script_uuid):
        result = backend.search(object_type="script",
                                attribute="uuid",
                                value=script_uuid,
                                return_type="rel_path")
        if not result:
            msg = _("Unknown script: {script_uuid}")
            msg = msg.format(script_uuid=script_uuid)
            raise UnknownObject(msg)
        script_path = result[0]
        return script_path
    push_script_name = "push_script.sh"
    scripts_unit = config.get_default_unit("script")
    default_push_script = f"{scripts_unit}/{push_script_name}"
    # Imported where it is used: this module takes nothing else from the
    # object classes.
    from otpme.lib.classes.otpme_object import uuid_orphans
    config.register_config_parameter(name="default_otp_push_script",
                                    ctype=str,
                                    getter=script_getter,
                                    setter=script_setter,
                                    default_value=default_push_script,
                                    orphans=uuid_orphans,
                                    # It gets the access data below.
                                    admin_only=True,
                                    object_types=api_object_types)
    # How the default push script gets into the SMS or mail gateway, see
    # OtppushToken.get_api_env(). admin_only, the URL too: who can change
    # it could have the key sent to them.
    for name in ("push_token_api_url", "push_token_api_username"):
        config.register_config_parameter(name=name,
                                        ctype=str,
                                        admin_only=True,
                                        object_types=api_object_types)
    for name in SECRET_API_PARAMETERS:
        config.register_config_parameter(name=name,
                                        ctype=str,
                                        setter=api_secret_setter,
                                        getter=api_secret_getter,
                                        sensitive=True,
                                        admin_only=True,
                                        object_types=api_object_types)
    # The sender of the mail with the OTP. No default, as for
    # sso_recovery_mail_from: without it no mail is sent.
    config.register_config_parameter(name="push_token_mail_from",
                                    ctype=str,
                                    object_types=object_types)
    # Register push script.
    config.register_base_object("script", push_script_name)

@match_class_typing
class OtppushToken(Token):
    """ Class for OTP push tokens (e.g. send OTP via SMS). """
    # OTP delivered out-of-band over a separate channel (SMS/push):
    # otp + multiple-channel-auth.
    oidc_amr_values = ['otp', 'mca']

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
        self.token_type = "otp_push"
        # Set password type.
        self.pass_type = "otp_push"
        # The user types the OTP we pushed. Note the first stage sends
        # the OTP and always 'fails'; AuthHandler switches counting off
        # for that one request itself.
        self.count_fails = True
        # Set default values.
        self.push_script = None
        self.push_script_options = None
        self.push_type = None
        self.push_target = None
        self.push_address = None
        self.allow_offline = None
        self.password_hash = None
        self.send_password = True
        #self.valid_modes = [ 'mode1', 'mode2']

    def _get_object_config(self):
        """ Merge token config with config from parent class. """
        token_config = {
            'PASSWORD'                  : {
                                            'var_name'      : 'password_hash',
                                            'type'          : str,
                                            'required'      : True,
                                            'encryption'    : config.disk_encryption,
                                        },

            'PASSWORD_HASH_PARAMS'      : {
                                            'var_name'      : 'password_hash_params',
                                            'type'          : list,
                                        },

            'PUSH_SCRIPT'               : {
                                            'var_name'      : 'push_script',
                                            'type'          : 'uuid',
                                            'required'      : True,
                                        },

            'PUSH_SCRIPT_OPTIONS'       : {
                                            'var_name'      : 'push_script_options',
                                            'type'          : list,
                                            'required'      : False,
                                        },

            # See PUSH_TARGETS. A token without them sends to "mail".
            'PUSH_TYPE'                 : {
                                            'var_name'      : 'push_type',
                                            'type'          : str,
                                            'required'      : False,
                                        },

            'PUSH_TARGET'               : {
                                            'var_name'      : 'push_target',
                                            'type'          : str,
                                            'required'      : False,
                                        },

            'PUSH_ADDRESS'              : {
                                            'var_name'      : 'push_address',
                                            'type'          : str,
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
                ]

    def set_variables(self):
        """ Set instance variables. """
        # Run parent class method that may override default values with those
        # read from config.
        Token.set_variables(self)

    @check_acls(['test'])
    def test(
        self,
        password: Union[str,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """
        Test if the given password/OTP can be verified by this token
        and send OTP via SMS.
        """
        ok_message = _("Token verified successful.")
        error_message = _("Password verification failed.")

        # Get password from user.
        pass_prompt = _("Password: ")
        if not password:
            password = callback.askpass(pass_prompt)

        if not password:
            return callback.error(_("Unable to get password."))

        # Verify push password.
        verify_status = self.verify_static(password=str(password), **kwargs)
        if not verify_status:
            return callback.error(error_message)

        # It counts like the OTP of a login: otherwise a loop of tests
        # sends as many as it likes.
        _lock = self._push_lock()
        try:
            self._count_push_sent(self._push_limit_id("test"),
                                self._get_max_per_hour(),
                                time.time())
        except LimitReached as e:
            return callback.error(str(e))
        finally:
            _lock.release()

        # Send an OTP, so the script is tested too. Nothing is kept of it,
        # no login takes it.
        callback.send(_("Calling push script to send OTP to user..."))
        try:
            self._run_push_script(self._gen_push_otp())
        except Exception as e:
            return callback.error(str(e))

        return callback.ok(ok_message)

    def verify(self, **kwargs):
        """ Never true: this token is verified by verify_push() only.

        Callers of verify() take a password that matches for a login, and
        the push password is only half of one. """
        return None

    def _push_state_id(self, access_group: str):
        """ Where the OTP sent for a login to <access_group> is kept. """
        state_hash = stuff.gen_sha256(f"{self.uuid}:{access_group}")
        return f"{STATE_DICT}:{state_hash}"

    def _push_limit_id(self, access_group: str):
        """ Where the times of the OTPs sent are kept. Of an enrollment
        per user: each one makes a new token. """
        owner = self.uuid
        if access_group == ENROLL_GROUP:
            owner = f"{self.owner_uuid}:{ENROLL_GROUP}"
        state_hash = stuff.gen_sha256(f"{owner}:sent")
        return f"{STATE_DICT}:{state_hash}"

    def _get_push_state(self, state_id: str):
        """ The state, None if there is none or it is spent. """
        try:
            state = multiprocessing.otp_push_states.get(state_id)
        except KeyError:
            return None
        if state.get('spent'):
            return None
        return state

    def _set_push_state(self, state_id: str, state: dict, expires: float):
        """ Store a state on all nodes: the next login may reach any. """
        expiry = max(1, int(expires - time.time()))
        add_cluster_state(multiprocessing.otp_push_states,
                        state_id=state_id,
                        state_data=state,
                        expiry=expiry,
                        timeout=STATE_SYNC_TIMEOUT)

    def _spend_push_state(self, state_id: str, state: dict):
        """ Mark the state of an OTP spent, on all nodes.

        Not deleted: the delete is not waited for, and the next login
        that gets the lock on another node may still find the OTP
        there. Written, the other nodes have it before the lock is given
        back. Nothing of the OTP is left in it, and it runs out with the
        OTP. """
        self._set_push_state(state_id, {'spent': True}, state['otp_expires'])

    def _del_push_state(self, state_id: str):
        try:
            multiprocessing.otp_push_states.delete(state_id)
        except KeyError:
            pass
        cluster_sync_state_delete(state_id)

    def gen_used_hash(self, data: str):
        """ A token from before there was a salt has none. What is hashed
        starts with the random nonce of the OTP. """
        if not self.used_otp_salt:
            return stuff.gen_sha256(data + self.password_hash)
        return super().gen_used_hash(data)

    def _push_lock(self):
        """ Logins with this token one by one, on all nodes. Without it
        many of them at once would all read the same count of wrong
        OTPs or of OTPs sent, and the same OTP could be used twice.

        A login must not stop for a master failover: with no master that
        gives locks, the lock holds on this node only (fallback). Then,
        for up to cluster_lock.MAX_TTL seconds after a failover or while
        the master cannot be reached, two logins on two nodes may both
        use the same OTP. Known and accepted, see otpme-cluster(1). """
        _lock = ClusterLock(f"otp_push:{self.uuid}",
                            ttl=LOCK_TTL,
                            fallback=True)
        _lock.acquire()
        return _lock

    def _gen_push_otp(self):
        return f"{secrets.randbelow(10 ** OTP_LEN):0{OTP_LEN}d}"

    def _push_otp_hash(self, otp: str, nonce: str, access_group: str):
        """ What is kept of the OTP. Keyed with the password hash: the
        states are in the cache and the journal, and six digits are
        found from a plain hash at once. """
        return hmac.new(self.password_hash.encode(),
                        f"{access_group}:{nonce}:{otp}".encode(),
                        hashlib.sha256).hexdigest()

    def verify_push(
        self,
        password: Union[str,None],
        access_group: str,
        session_uuid: Union[str,None]=None,
        ):
        """ Verify the password of a login.

        True: push password and the OTP we sent for this accessgroup.
        "push": the push password alone, an OTP should be sent.
        None: neither of them. """
        if not password or not self.password_hash:
            return None
        _lock = self._push_lock()
        try:
            state_id = self._push_state_id(access_group)
            state = self._get_push_state(state_id)
            otp = password[-OTP_LEN:]
            push_password = password[:-OTP_LEN]
            if state and time.time() < state['otp_expires'] \
            and push_password and otp.isascii() and otp.isdigit():
                # Only who knows the password can use up the tries.
                if self.verify_static(password=push_password):
                    return self._verify_pushed_otp(otp, state, state_id,
                                                access_group, session_uuid)
        finally:
            _lock.release()
        if self.verify_static(password=password):
            return PUSH
        return None

    def verify_push_id(
        self,
        push_id: str,
        otp: Union[str,None],
        access_group: str,
        session_uuid: Union[str,None]=None,
        ):
        """ Verify the OTP of a login that has the push ID for the
        password. True, or None. Only who has it can use up the tries. """
        if not otp or not self.password_hash:
            return None
        _lock = self._push_lock()
        try:
            state = get_push_state(push_id)
            if not state:
                return None
            if state['token_uuid'] != self.uuid:
                return None
            if state['access_group'] != access_group:
                return None
            if len(otp) != OTP_LEN or not (otp.isascii() and otp.isdigit()):
                return None
            return self._verify_pushed_otp(otp, state,
                                        self._push_state_id(access_group),
                                        access_group, session_uuid)
        finally:
            _lock.release()

    def _verify_pushed_otp(
        self,
        otp: str,
        state: dict,
        state_id: str,
        access_group: str,
        session_uuid: Union[str,None]=None,
        ):
        """ Verify the OTP of a login whose push password is correct. """
        otp_hash = self._push_otp_hash(otp, state['nonce'], access_group)
        if not hmac.compare_digest(otp_hash, state['otp_hash']):
            state['tries'] += 1
            log_msg = _("Wrong pushed OTP for token '{token_path}' ({tries}/{max_tries}).", log=True)[1]
            log_msg = log_msg.format(token_path=self.rel_path,
                                    tries=state['tries'],
                                    max_tries=MAX_TRIES)
            logger.warning(log_msg)
            if state['tries'] >= MAX_TRIES:
                self._spend_push_state(state_id, state)
            else:
                self._set_push_state(state_id, state, state['otp_expires'])
            return None
        # Spent on all nodes before the lock is given back. The used OTP
        # is there for a node the state sync did not reach in time.
        used_id = f"{state['nonce']}:{otp}"
        self._spend_push_state(state_id, state)
        if self.is_used_otp(used_id):
            log_msg = _("Pushed OTP of token '{token_path}' was used already.", log=True)[1]
            log_msg = log_msg.format(token_path=self.rel_path)
            logger.warning(log_msg)
            return None
        # Under the push lock of this token, which every login of it
        # takes: no second cluster lock for it. With the lock on this
        # node only (fallback), a login on another node may have used it
        # since: not the error of a caller, a used OTP as above.
        try:
            self._add_used_otp(otp=used_id,
                            expiry=state['otp_expires'],
                            session_uuid=session_uuid,
                            locked=True)
        except OTPAlreadyUsed:
            log_msg = _("Pushed OTP of token '{token_path}' was used already.", log=True)[1]
            log_msg = log_msg.format(token_path=self.rel_path)
            logger.warning(log_msg)
            return None
        return True

    def verify_static(self, password: str, **kwargs):
        """ Verify given password against 'password' token. """
        # Create password hash.
        password_hash = self.gen_password_hash(password=password)
        if hmac.compare_digest(password_hash, self.password_hash):
            return True
        return None
        # This point should never be reached.
        msg = _("WARNING: You may have hit a BUG of Token().verify_static().")
        raise Exception(msg)

    @check_acls(['edit:push_script'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("change push script {push_script}")
    def change_push_script(
        self,
        push_script: Union[str,None]=None,
        script_options: Union[List,str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change token push script. """
        # Without a script the token can not be used.
        if not push_script:
            return callback.error(_("Need a push script."))
        # The command gives what is behind the "--" as one string.
        if isinstance(script_options, str):
            script_options = script_options.split()
        # change_script() sets what it is given, none would leave the
        # script without its arguments.
        if not script_options:
            script_options = list(DEFAULT_SCRIPT_OPTIONS)
        # The script that gets the access data, see get_api_env().
        default_script = self.get_config_parameter("default_otp_push_script",
                                                apply_getter=False)
        result = backend.search(object_type="script",
                                attribute="rel_path",
                                value=push_script,
                                return_type="uuid",
                                realm=self.realm,
                                site=self.site)
        is_default_script = bool(result and default_script
                                and result[0] == default_script)
        refused = check_script_options(script_options,
                                    default_script=is_default_script)
        if refused:
            return callback.error(refused)
        msg = _("Change push script of token '{token_path}' to '{script}'?: ")
        msg = msg.format(token_path=self.rel_path, script=push_script)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_push_script",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()
        return self.change_script(script_var='push_script',
                        script_options_var='push_script_options',
                        script=push_script,
                        script_options=script_options,
                        callback=callback,
                        **kwargs)

    @check_acls(['edit:push_target'])
    @object_lock(full_lock=True)
    @backend.transaction
    # The address is nobody's business who reads the log.
    @audit_log(ignore_args=['push_address'])
    @object_changelog("change push target {push_type} {push_target}")
    def change_push_target(
        self,
        push_type: str,
        push_target: Union[str,None]=None,
        push_address: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change how the OTP is sent, and where to. """
        try:
            push_target, \
            push_address = self._check_push_target(push_type,
                                                push_target,
                                                push_address)
        except ValueError as e:
            return callback.error(str(e))

        msg = _("Change push target of token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_push_target",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        self.push_type = push_type
        self.push_target = push_target
        self.push_address = push_address
        return self._cache(callback=callback)

    def _check_push_target(
        self,
        push_type: str,
        push_target: Union[str,None]=None,
        push_address: Union[str,None]=None,
        allow_admin: bool=True,
        ):
        """ Check a new push target. Returns what to store as target and
        as address, ValueError if it is not allowed. """
        if push_type not in self._get_push_types():
            msg = _("Push type not allowed (push_token_types): {push_type}")
            msg = msg.format(push_type=push_type)
            raise ValueError(msg)
        parameter = ATTRIBUTE_PARAMETERS[push_type]
        if self.get_config_parameter(parameter):
            # It would be stored and do nothing, until somebody removes
            # the parameter.
            if push_target:
                msg = _("The target is set by {parameter}, it cannot be chosen.")
                msg = msg.format(parameter=parameter)
                raise ValueError(msg)
            return None, None
        targets = PUSH_TARGETS[push_type]
        if not push_target:
            push_target = list(targets)[0]
        if push_target != CUSTOM_TARGET:
            if push_target not in targets:
                msg = _("Invalid target, use one of: {targets}")
                msg = msg.format(targets=", ".join(list(targets) + [CUSTOM_TARGET]))
                raise ValueError(msg)
            if push_address:
                msg = _("An address is only for the target 'custom'.")
                raise ValueError(msg)
            return push_target, None
        if not push_address:
            msg = _("Need an address.")
            raise ValueError(msg)
        country_code = self.get_config_parameter("push_token_phone_country_code")
        push_address = check_push_address(push_type, push_address,
                                        country_code=country_code)
        # An admin may, whatever the parameters say.
        if allow_admin:
            if not config.auth_token or config.auth_token.is_admin():
                return push_target, push_address
        if not self.get_config_parameter("push_token_custom_address"):
            msg = _("No own address allowed (push_token_custom_address).")
            raise ValueError(msg)
        if push_type == PUSH_SMS:
            check_phone_allowed(push_address, self)
        return push_target, push_address

    def set_push_target(
        self,
        push_type: str,
        push_target: Union[str,None]=None,
        push_address: Union[str,None]=None,
        callback: JobCallback=default_callback,
        ):
        """ Set the push target the owner chose in the portal, which has
        no ACL. ValueError if the parameters do not allow it: they count
        for an admin as well, the page shows the same to everybody. """
        push_target, \
        push_address = self._check_push_target(push_type,
                                            push_target,
                                            push_address,
                                            allow_admin=False)
        self.push_type = push_type
        self.push_target = push_target
        self.push_address = push_address
        return self._cache(callback=callback)

    def check_push_target(
        self,
        push_type: str,
        push_target: Union[str,None]=None,
        push_address: Union[str,None]=None,
        ):
        """ A target the owner chose, as send_otp() and set_push_target()
        take it. A list: that is what a state gives back. """
        push_target, \
        push_address = self._check_push_target(push_type,
                                            push_target,
                                            push_address,
                                            allow_admin=False)
        return [push_type, push_target, push_address]

    def get_masked_address(self, owner):
        """ How the OTP is sent and where to, as the portal shows it. No
        address if the OTP cannot be sent. """
        try:
            push_type, address = self._get_push_address(owner)
        except OTPmeException:
            return self.push_type or PUSH_MAIL, None
        return push_type, mask_address(address)

    def _get_push_types(self):
        """ The push types allowed. An empty list is none of them. """
        push_types = self.get_config_parameter("push_token_types")
        if push_types is None:
            push_types = DEFAULT_PUSH_TYPES
        return [x for x in push_types if x in PUSH_TARGETS]

    def get_push_attribute(self, target: Union[List,None]=None):
        """ The attribute of the user the OTP goes to. None if it goes to
        the address the token has itself. <target>: of this one, and not
        of the one the token has. """
        push_type, push_target = (target or (self.push_type,
                                            self.push_target))[:2]
        push_type = push_type or PUSH_MAIL
        attribute = self.get_config_parameter(ATTRIBUTE_PARAMETERS[push_type])
        if attribute:
            return attribute
        targets = PUSH_TARGETS[push_type]
        return targets.get(push_target or list(targets)[0])

    def _get_push_address(self, owner, target: Union[List,None]=None):
        """ How the OTP is sent and where to, as (type, address).

        OTPmeException if there is no address. No other one is taken: it
        may be the mailbox this login is to protect. """
        push_type, _target, push_address = target or (self.push_type,
                                                    self.push_target,
                                                    self.push_address)
        push_type = push_type or PUSH_MAIL
        if push_type not in self._get_push_types():
            msg = _("Push type not allowed (push_token_types): {push_type}")
            msg = msg.format(push_type=push_type)
            raise OTPmeException(msg)
        attribute = self.get_push_attribute(target)
        if not attribute:
            if not push_address:
                msg = _("Token has no push address: {token_path}")
                msg = msg.format(token_path=self.rel_path)
                raise OTPmeException(msg)
            return push_type, push_address
        address = owner.get_attribute(attribute)
        if not address:
            msg = _("User '{user}' has no address to send the OTP to: {attribute}")
            msg = msg.format(user=owner.name, attribute=attribute)
            raise OTPmeException(msg)
        address = address[0]
        if push_type != PUSH_SMS:
            return push_type, address
        # One number, as +<country code><number>. Whatever is in the
        # attribute: "0163 1234567", or two numbers that a profile edit
        # took before it checked them.
        #
        # And one the prefixes allow, as a profile edit asks for. That
        # one asks only with an SMS token at the attribute: a number set
        # before there was one, or before the token sent SMS, was not
        # asked about. Nor one an admin or an import set.
        country_code = self.get_config_parameter("push_token_phone_country_code")
        try:
            address = check_push_address(push_type, address,
                                        country_code=country_code)
            check_phone_allowed(address, self, need_prefixes=False)
        except ValueError as e:
            msg = _("No OTP to the phone number of user '{user}' in {attribute}: {error}")
            msg = msg.format(user=owner.name, attribute=attribute, error=e)
            raise OTPmeException(msg) from None
        return push_type, address

    def _get_max_per_hour(self):
        """ otp_push_max_per_hour. A site from before the parameter does
        not have it until it is upgraded. No value must not mean no
        limit. """
        max_per_hour = self.get_config_parameter("otp_push_max_per_hour")
        if max_per_hour is None:
            max_per_hour = DEFAULT_MAX_PER_HOUR
        return max_per_hour

    def _count_push_sent(self, limit_id: str, max_per_hour: int, now: float):
        """ Count an OTP that is about to be sent, or raise LimitReached
        if <limit_id> has sent <max_per_hour> within the last hour. Call
        it under _push_lock(). """
        sent_times = []
        limit_state = self._get_push_state(limit_id)
        if limit_state:
            sent_times = [x for x in limit_state['sent_times']
                        if now - x < 3600]
        if max_per_hour and len(sent_times) >= max_per_hour:
            msg = _("Token '{token_path}' has sent {max_otps} OTPs within an hour (otp_push_max_per_hour).")
            msg = msg.format(token_path=self.rel_path,
                            max_otps=max_per_hour)
            raise LimitReached(msg)
        sent_times.append(now)
        self._set_push_state(limit_id, {'sent_times':sent_times}, now + 3600)

    def send_otp(self, access_group: str, target: Union[List,None]=None):
        """ Make an OTP for a login to <access_group> and send it.

        <target>: a new target (check_push_target()) the OTP is to
        confirm. It is sent there, and the state keeps it.

        An OTP sent less than RESEND_WAIT seconds ago is still good, no
        other is sent then. Raises LimitReached if the token has sent too
        many, and OTPmeException if the OTP could not be sent.

        Returns the push ID: it stands for the password in a login that
        sends the OTP on its own, see verify_push_id(). """
        now = time.time()
        state_id = self._push_state_id(access_group)
        limit_id = self._push_limit_id(access_group)
        max_per_hour = self._get_max_per_hour()
        _lock = self._push_lock()
        try:
            state = self._get_push_state(state_id)
            push_id, push_id_hash = gen_push_id(state_id)
            # One that went somewhere else confirms nothing here, and one
            # from before a new push password is no good any more.
            password_id = self._push_otp_hash("", state_id, access_group)
            if state and now - state['sent'] < RESEND_WAIT \
            and state.get('target') == target \
            and state.get('password_id', password_id) == password_id:
                log_msg = _("OTP was sent a moment ago, not sending another one: {token_path}", log=True)[1]
                log_msg = log_msg.format(token_path=self.rel_path)
                logger.info(log_msg)
                # The one who asks now has the password as well: a
                # second try of the same user, or another browser.
                push_ids = list(state.get('push_ids') or [])
                state['push_ids'] = (push_ids + [push_id_hash])[-MAX_PUSH_IDS:]
                state.setdefault('token_uuid', self.uuid)
                state.setdefault('access_group', access_group)
                self._set_push_state(state_id, state, state['otp_expires'])
                return push_id
            self._count_push_sent(limit_id, max_per_hour, now)
            # Before the script is run: a slow one may deliver the OTP
            # after we gave up waiting for it.
            otp = self._gen_push_otp()
            nonce = stuff.gen_secret(len=32)
            state = {
                    'otp_hash'      : self._push_otp_hash(otp, nonce, access_group),
                    'nonce'         : nonce,
                    'sent'          : now,
                    'otp_expires'   : now + OTP_LIFETIME,
                    'tries'         : 0,
                    'push_ids'      : [push_id_hash],
                    'token_uuid'    : self.uuid,
                    'access_group'  : access_group,
                    'target'        : target,
                    'password_id'   : password_id,
                    }
            self._set_push_state(state_id, state, state['otp_expires'])
        finally:
            _lock.release()
        try:
            self._run_push_script(otp, target)
        except TimeoutReached:
            raise
        except Exception:
            # Nobody got it. The next try must not have to wait.
            self._del_push_state(state_id)
            raise
        return push_id

    def get_api_env(self, script_uuid: str):
        """ The access data of the gateway, as environment of the script.

        Only for the script of default_otp_push_script, which an admin
        chose. Any other one can be set by who may change the token.

        Called in scriptd, so nothing of it goes through the queue. With
        the stored values: the getter of the script gives its path, and
        the one of the secrets gives "<hidden>". """
        default_script = self.get_config_parameter("default_otp_push_script",
                                                apply_getter=False)
        if not default_script or script_uuid != default_script:
            return {}
        # Options from before change_push_script() checked them, or set
        # for another script that is the default one by now.
        refused = check_script_options(self.push_script_options,
                                    default_script=True)
        if refused:
            log_msg = _("Push script gets no access data: {token_path}: {refused}", log=True)[1]
            log_msg = log_msg.format(token_path=self.rel_path, refused=refused)
            logger.warning(log_msg)
            return {}
        api_env = {}
        for parameter, variable in API_ENVIRONMENT.items():
            value = self.get_config_parameter(parameter, apply_getter=False)
            if value is None:
                continue
            if parameter in SECRET_API_PARAMETERS:
                value = open_api_secret(value)
            api_env[variable] = value
        api_env.update(self.get_smtp_env())
        return api_env

    def get_smtp_env(self):
        """ The SMTP relay of OTPme, see get_api_env(). """
        smtp_env = {}
        parameters = dict(SMTP_ENVIRONMENT)
        # Who does not log in to the relay does not need these.
        if self.get_config_parameter("smtp_relay_auth"):
            parameters.update(SMTP_AUTH_ENVIRONMENT)
        for parameter, variable in parameters.items():
            value = self.get_config_parameter(parameter)
            if value is None:
                continue
            smtp_env[variable] = str(value)
        return smtp_env

    def send_push_notice(self, notice: str, address: List):
        """ Send <notice>, a text and no OTP, to <address> (type,
        address) with the push script. The script finds it in $NOTICE,
        $OTP is empty. A script that does not know it fails on the
        missing OTP: OTPmeException, as for any other failure. """
        self._run_push_script(None, notice=notice, address=address)

    def _run_push_script(
        self,
        otp: Union[str,None],
        target: Union[List,None]=None,
        notice: Union[str,None]=None,
        address: Union[List,None]=None,
        ):
        """ Send the OTP via push script. Or a <notice> to <address>
        (type, address), see send_push_notice(). """
        owner = backend.get_object(object_type="user",
                                uuid=self.owner_uuid)
        if not owner:
            msg = _("Unknown token owner: {token_path}")
            msg = msg.format(token_path=self.rel_path)
            raise OTPmeException(msg)
        if not self.push_script:
            msg = _("No push script configured: {token_path}")
            msg = msg.format(token_path=self.rel_path)
            raise OTPmeException(msg)

        if address:
            push_type, address = address
        else:
            # The script gets this one address and no other.
            push_type, address = self._get_push_address(owner, target)

        script_options = list(self.push_script_options
                                or DEFAULT_SCRIPT_OPTIONS)
        # Options from before change_push_script() checked them.
        refused = check_script_options(script_options)
        if refused:
            msg = _("Push script not run: {token_path}: {refused}")
            msg = msg.format(token_path=self.rel_path, refused=refused)
            raise OTPmeException(msg)

        # Set push script parameters.
        push_script_parms = {
                'otp'           : otp,
                'notice'        : notice,
                'username'      : owner.name,
                'options'       : script_options,
                'push_type'     : push_type,
                'phone_number'  : address if push_type == PUSH_SMS else None,
                'mail'          : address if push_type == PUSH_MAIL else None,
                # scriptd gets the access data itself, see get_api_env().
                'token_uuid'    : self.uuid,
                }

        push_script_oid = backend.get_oid(object_type="script", uuid=self.push_script)
        log_msg = _("Starting token push script: {script}", log=True)[1]
        log_msg = log_msg.format(script=push_script_oid)
        logger.debug(log_msg)

        # Not as the user: the script has the access data of the gateway,
        # and a user could read them.
        script_user = config.push_script_user or config.root_script_user
        script_group = config.push_script_group or config.root_script_group

        # Run it, but do not let a slow gateway hold up the login for ever.
        push_script_result = run_script(script_type="push_script",
                                    script_uuid=self.push_script,
                                    script_parms=push_script_parms,
                                    user=script_user,
                                    group=script_group,
                                    timeout=SCRIPT_TIMEOUT)
        if not push_script_result:
            msg = _("Token push script failed: {script}")
            msg = msg.format(script=push_script_oid)
            raise OTPmeException(msg)

    @backend.transaction
    def _add(
        self,
        password: Union[str,None]=None,
        weak_password: bool=False,
        no_token_infos: bool=False,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Add a token. """
        return_message = None

        self.used_otp_salt = stuff.gen_secret(32)

        # A password we make up has the length the config says, and not
        # the policy.
        new_pass = password
        if new_pass is None:
            weak_password = True
            pass_len = self.get_config_parameter("otp_push_default_pass_len")
            new_pass = stuff.gen_password(pass_len)

        if not self.change_password(password=new_pass,
                            verify_acls=False,
                            force=True,
                            weak_password=weak_password,
                            callback=callback):
            return callback.error()

        # Shown to who may see it now, when the token is made. Nobody can
        # see it later, only its hash is kept. A given password the
        # creator knows already.
        if no_token_infos or password is not None:
            pass
        elif self.verify_acl("view_all:initial_secret"):
            msg = _("Push password: {password}")
            return_message = msg.format(password=new_pass)
        else:
            return_message = _("Push password not shown. This needs the ACL view:initial_secret.")

        # Set default push script.
        default_push_script = self.get_config_parameter("default_otp_push_script")
        if verbose_level > 0:
            msg = _("Setting default push script: {script}")
            msg = msg.format(script=default_push_script)
            callback.send(msg)

        # An admin chose it for new tokens: who may add one needs no
        # right on the script, and adding is the action the policies were
        # asked about. Without it the token cannot be used.
        if not self.change_push_script(push_script=default_push_script,
                                force=True,
                                verify_acls=False,
                                run_policies=False,
                                callback=callback):
            return callback.error()

        # ok(None) is None, and that reads as a failure.
        if return_message is None:
            return callback.ok()
        return callback.ok(return_message)

    def show_config(self, callback: JobCallback=default_callback, **kwargs):
        """ Show token config. """
        if not self.verify_acl("view_public:object"):
            msg = denied_msg(self, "view_public:object")
            return callback.error(msg, exception=PermissionDenied)

        lines = []

        push_script = ""
        # Which script a token has is no secret: "view" shows it.
        if self.verify_acl("view:push_script"):
            if self.push_script:
                x = backend.get_object(object_type="script",
                                        uuid=self.push_script)
                push_script = x.rel_path
        lines.append(f'PUSH_SCRIPT="{push_script}"')

        push_script_options = ""
        if self.verify_acl("view:push_script"):
            if self.push_script_options:
                push_script_options = " ".join(self.push_script_options)
        lines.append(f'PUSH_SCRIPT_OPTIONS="{push_script_options}"')

        push_type = ""
        push_target = ""
        if self.verify_acl("view:push_target"):
            push_type = self.push_type or PUSH_MAIL
            push_target = self.push_target or ""
        lines.append(f'PUSH_TYPE="{push_type}"')
        lines.append(f'PUSH_TARGET="{push_target}"')

        push_address = ""
        if self.verify_acl("view:push_address"):
            push_address = self.push_address or ""
        lines.append(f'PUSH_ADDRESS="{push_address}"')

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

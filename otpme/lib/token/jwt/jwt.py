# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" JWT token: a token for the REST API.

It never logs in anywhere. What it does is hold the one JWT that is
valid for it: gen_jwt signs a new one with the site key and keeps its
ID (jti) on the token, the JWT itself is kept nowhere. A request comes
with the JWT, verify_jwt() checks the signature, the claims and that
the jti is still the one on the token. A new gen_jwt replaces the jti,
so the JWT before it stops working at once; del_jwt and disabling the
token stop it too.

What the token may do comes from its roles, groups and ACLs, as with
every other token.
"""
import os
import time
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
from otpme.lib import backend
from otpme.lib import otpme_acl
from otpme.lib import jwt as _jwt
from otpme.lib.humanize import units
from otpme.lib.audit import audit_log
from otpme.lib.otpme_acl import denied_msg
from otpme.lib.otpme_acl import check_acls
from otpme.lib.classes.token import Token
from otpme.lib.locking import object_lock
from otpme.lib.job.callback import JobCallback
from otpme.lib.changelog import object_changelog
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

# Who the JWT is for, and what kind of JWT it is (RFC 9068).
JWT_AUDIENCE = "otpme-rest"
JWT_TYPE = "at+jwt"
JWT_ALGORITHM = "RS256"

read_acls =  []
write_acls =  []

read_value_acls = {
                "view"      : [
                            "jwt",
                            ],
            }

write_value_acls = {
                "generate"  : [
                            "jwt",
                            ],
                "delete"    : [
                            "jwt",
                            ],
            }

default_acls = []

recursive_default_acls = []

commands = {
    'gen_jwt'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'gen_jwt',
                    'oargs'             : ['valid'],
                    'job_type'          : 'process',
                    },
                },
            },
    'del_jwt'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'del_jwt',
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
REGISTER_AFTER = []

def register():
    """ Register object. """
    register_hooks()
    register_token_type()
    register_commands("token",
                    commands,
                    sub_type="jwt",
                    sub_type_attribute="token_type")

def register_hooks():
    config.register_auth_on_action_hook("token", "gen_jwt")
    config.register_auth_on_action_hook("token", "del_jwt")

def register_token_type():
    """ Register token type. """
    config.register_sub_object_type("token", "jwt", version=1)

def get_issuer(realm=None, site=None):
    """ The iss of the JWTs of a site. """
    if realm is None:
        realm = config.realm
    if site is None:
        site = config.site
    return f"{realm}/{site}"

def get_key_id(site):
    """ The kid of the JWTs of a site: the fingerprint of its key.

    Taken from the public key of the site certificate, which is the key
    the JWT is checked with. The private key that signs is the one of
    the same certificate, so both ends get the same kid.
    """
    public_key = site._cert_public_key
    if public_key is None:
        msg = _("Site has no certificate: {site}")
        msg = msg.format(site=site.name)
        raise OTPmeException(msg)
    return public_key.fingerprint()

def verify_jwt(jwt_string):
    """ Check a JWT and return the token it is for.

    Raises OTPmeException with what was wrong. That is for the log:
    whoever sent the JWT gets to know nothing but that it was refused.
    """
    import jwt as pyjwt
    site = backend.get_object(object_type="site", uuid=config.site_uuid)
    if not site:
        msg = _("Unknown site: {site}")
        msg = msg.format(site=config.site)
        raise OTPmeException(msg)
    try:
        header = pyjwt.get_unverified_header(jwt_string)
    except Exception as e:
        msg = _("Invalid JWT: {error}")
        msg = msg.format(error=e)
        raise OTPmeException(msg) from None
    if header.get('alg') != JWT_ALGORITHM:
        msg = _("Wrong JWT algorithm: {alg}")
        msg = msg.format(alg=header.get('alg'))
        raise OTPmeException(msg)
    if header.get('typ') != JWT_TYPE:
        msg = _("Wrong JWT type: {typ}")
        msg = msg.format(typ=header.get('typ'))
        raise OTPmeException(msg)
    if header.get('kid') != get_key_id(site):
        msg = _("JWT not signed with the key of this site.")
        raise OTPmeException(msg)
    try:
        claims = _jwt.decode(jwt=jwt_string,
                            key=site._cert_public_key,
                            algorithm=JWT_ALGORITHM,
                            audience=JWT_AUDIENCE,
                            issuer=get_issuer(),
                            options={'require': ['iss', 'sub', 'aud',
                                                'iat', 'jti']})
    except Exception as e:
        msg = _("JWT verification failed: {error}")
        msg = msg.format(error=e)
        raise OTPmeException(msg) from None
    token_uuid = claims['sub']
    token = backend.get_object(object_type="token", uuid=token_uuid)
    if not token:
        msg = _("Unknown token: {uuid}")
        msg = msg.format(uuid=token_uuid)
        raise OTPmeException(msg)
    if token.token_type != "jwt":
        msg = _("Not a JWT token: {token}")
        msg = msg.format(token=token.rel_path)
        raise OTPmeException(msg)
    if not token.enabled:
        msg = _("Token disabled: {token}")
        msg = msg.format(token=token.rel_path)
        raise OTPmeException(msg)
    if not token.jwt_id or claims['jti'] != token.jwt_id:
        msg = _("JWT no longer valid: {token}")
        msg = msg.format(token=token.rel_path)
        raise OTPmeException(msg)
    owner = backend.get_object(object_type="user", uuid=token.owner_uuid)
    if not owner or not owner.enabled:
        msg = _("Owner of token disabled: {token}")
        msg = msg.format(token=token.rel_path)
        raise OTPmeException(msg)
    return token

@match_class_typing
class JwtToken(Token):
    """ A token that holds one JWT for the REST API. """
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
        self.token_type = "jwt"
        # No login takes this pass type (see AuthHandler), so the token
        # never logs in.
        self.pass_type = "jwt"
        # Nothing to guess at: the JWT is checked by its signature.
        self.count_fails = False
        self.need_password = False
        # No offline logins, no links to it, no 802.1X.
        self.allow_offline = None
        self.offline_expiry = 0
        self.offline_unused_expiry = 0
        self.keep_session = False
        self.support_links = False
        self.support_dot1x = False
        # The one valid JWT: its ID, when it was made and when it ends
        # (0: never).
        self.jwt_id = None
        self.jwt_issued = 0
        self.jwt_expires = 0

    def _get_object_config(self):
        """ Merge token config with config from parent class. """
        token_config = {
            'JWT_ID'                    : {
                                            'var_name'      : 'jwt_id',
                                            'type'          : str,
                                            'required'      : False,
                                        },
            'JWT_ISSUED'                : {
                                            'var_name'      : 'jwt_issued',
                                            'type'          : int,
                                            'required'      : False,
                                        },
            'JWT_EXPIRES'               : {
                                            'var_name'      : 'jwt_expires',
                                            'type'          : int,
                                            'required'      : False,
                                        },
            }

        # Use parent class method to merge token configs.
        return Token._get_object_config(self, token_config=token_config)

    @object_lock(full_lock=True)
    @backend.transaction
    def _add(
        self,
        valid: Union[str,None]=None,
        no_token_infos: bool=False,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Add a token and make its first JWT.

        The JWT is shown now, to who may make one (generate:jwt on the
        new token, from its parent's default ACLs). Without that ACL the
        token is added all the same and gen_jwt makes the JWT later.
        """
        try:
            valid_seconds = self._parse_valid(valid)
        except OTPmeException as e:
            return callback.error(str(e))
        if not self.verify_acl("generate:jwt"):
            if no_token_infos:
                return callback.ok()
            msg = _("JWT not made. This needs the ACL generate:jwt, then use gen_jwt.")
            return callback.ok(msg)
        try:
            jwt_string = self._make_jwt(valid_seconds)
        except OTPmeException as e:
            return callback.error(str(e))
        if _caller == "API":
            return jwt_string
        if no_token_infos:
            return callback.ok()
        return callback.ok(jwt_string)

    def _parse_valid(self, valid):
        """ --valid in seconds, 0 for none. """
        if not valid:
            return 0
        try:
            valid_seconds = units.time2int(valid, time_unit="s")
        except Exception as e:
            msg = _("Invalid value for valid: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from None
        if valid_seconds <= 0:
            msg = _("Invalid value for valid: {valid}")
            msg = msg.format(valid=valid)
            raise OTPmeException(msg)
        return valid_seconds

    def _make_jwt(self, valid_seconds=0):
        """ Sign a new JWT and keep its ID. The one before stops. """
        site = backend.get_object(object_type="site", uuid=config.site_uuid)
        sign_key = site._key
        if sign_key is None:
            msg = _("The key of the site is not here.")
            raise OTPmeException(msg)
        key_id = get_key_id(site)

        now = int(time.time())
        jwt_id = stuff.gen_secret(len=32)
        claims = {
                'iss'   : get_issuer(self.realm, self.site),
                'sub'   : self.uuid,
                'aud'   : JWT_AUDIENCE,
                'iat'   : now,
                'jti'   : jwt_id,
                }
        expires = 0
        if valid_seconds:
            expires = now + valid_seconds
            claims['exp'] = expires
        headers = {'kid': key_id, 'typ': JWT_TYPE}
        jwt_string = _jwt.encode(payload=claims,
                                key=sign_key,
                                algorithm=JWT_ALGORITHM,
                                headers=headers)

        self.jwt_id = jwt_id
        self.jwt_issued = now
        self.jwt_expires = expires
        return jwt_string

    def verify(self, *args, **kwargs):
        """ A JWT token does not log in. """
        return False

    @check_acls(['test'])
    def test(
        self,
        jwt: Union[str,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Check a JWT the way a REST request is checked.

        Asks for the JWT, like the other types ask for the password: on
        the command line it would end up in the shell history. Says why
        a JWT is refused, which a REST request does not: whoever may
        test the token may know.
        """
        if not jwt:
            jwt = callback.askpass(_("JWT: "))
        if not jwt:
            msg = _("Unable to get JWT.")
            return callback.error(msg)
        jwt = str(jwt).strip()
        try:
            token = verify_jwt(jwt)
        except OTPmeException as e:
            msg = _("JWT not valid: {error}")
            msg = msg.format(error=e)
            return callback.error(msg)
        if token.uuid != self.uuid:
            msg = _("JWT is for another token: {token}")
            msg = msg.format(token=token.rel_path)
            return callback.error(msg)
        msg = _("JWT verified: {token}")
        msg = msg.format(token=self.rel_path)
        return callback.ok(msg)

    @check_acls(['generate:jwt'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("generate JWT")
    def gen_jwt(
        self,
        valid: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Make a new JWT. The one before stops working. """
        if self.jwt_id:
            msg = _("The old JWT stops working. Generate a new JWT for token '{token_path}'?: ")
            msg = msg.format(token_path=self.rel_path)
            if not self.ask_change_confirmation(msg, force=force, callback=callback):
                return callback.abort()

        try:
            valid_seconds = self._parse_valid(valid)
        except OTPmeException as e:
            return callback.error(str(e))

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("gen_jwt",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        try:
            jwt_string = self._make_jwt(valid_seconds)
        except OTPmeException as e:
            return callback.error(str(e))
        self._cache(callback=callback)

        if _caller == "API":
            return jwt_string
        return callback.ok(jwt_string)

    @check_acls(['delete:jwt'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("delete JWT")
    def del_jwt(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Stop the JWT of the token. """
        if not self.jwt_id:
            msg = _("Token has no JWT.")
            return callback.error(msg)

        msg = _("Delete the JWT of token '{token_path}'?: ")
        msg = msg.format(token_path=self.rel_path)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("del_jwt",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        self.jwt_id = None
        self.jwt_issued = 0
        self.jwt_expires = 0
        return self._cache(callback=callback)

    def show_config(self, callback: JobCallback=default_callback, **kwargs):
        """ Show token config. """
        if not self.verify_acl("view_public:object"):
            msg = denied_msg(self, "view_public:object")
            return callback.error(msg, exception=PermissionDenied)

        jwt_id = ""
        jwt_issued = ""
        jwt_expires = ""
        if self.verify_acl("view:jwt"):
            if self.jwt_id:
                jwt_id = self.jwt_id
                jwt_issued = self.jwt_issued
                jwt_expires = self.jwt_expires

        lines = []
        lines.append(f'JWT_ID="{jwt_id}"')
        lines.append(f'JWT_ISSUED="{jwt_issued}"')
        lines.append(f'JWT_EXPIRES="{jwt_expires}"')

        return Token.show_config(self,
                                config_lines=lines,
                                callback=callback,
                                **kwargs)

    def show(self, **kwargs):
        """ Show token details. """
        return self.show_config(**kwargs)

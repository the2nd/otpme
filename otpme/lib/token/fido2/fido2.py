# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import json
import hashlib
from datetime import datetime
from cryptography import x509
from fido2.server import Fido2Server
from fido2.webauthn import RegistrationResponse
from fido2.webauthn import AttestedCredentialData
from fido2.webauthn import AuthenticationResponse
from cryptography.hazmat.primitives import serialization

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
from otpme.lib.otpme_acl import check_acls
from otpme.lib.otpme_acl import denied_msg
from otpme.lib import backend
from otpme.lib import otpme_acl
from otpme.lib.audit import audit_log
from otpme.lib.audit import emit_audit
from otpme.lib.changelog import object_changelog
from otpme.lib.classes.token import Token
from otpme.lib.locking import object_lock
from otpme.lib.encoding.base import encode
from otpme.lib.encoding.base import decode
from otpme.lib.job.callback import JobCallback
from otpme.lib.typing import match_class_typing
from otpme.lib.protocols.utils import register_commands
from otpme.lib.protocols.utils import fido2_challenge
from otpme.lib.protocols.utils import tag_test_challenge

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

default_callback = config.get_callback()

logger = config.logger

read_acls =  []
write_acls =  []

read_value_acls = {
                "view"      : [
                            "attestation_cert",
                            # show_config() offers it to whoever holds
                            # it, and it was in no list.
                            "credential_data",
                            "auth_script",
                            "offline_status",
                            "offline_expiry",
                            "offline_unused_expiry",
                            "session_keep",
                            ],
                }

write_value_acls = {
                "edit"      : [
                            "uv",
                            "auth_script",
                            "offline_expiry",
                            "offline_unused_expiry",
                            ],
                "enable"    : [
                            "auth_script",
                            "offline",
                            "session_keep",
                            ],
                "disable"   : [
                            "auth_script",
                            "offline",
                            "session_keep",
                            ],
                }

default_acls = []

recursive_default_acls = []

commands = {
    'uv'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'set_uv',
                    'args'              : ['uv'],
                    'job_type'          : 'thread',
                    },
                },
            },
    'test'   : {
            'default'    : {
                'exists'    : {
                    'method'            : 'test',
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
REGISTER_AFTER = []

def verify_attestation_cert(registration_data, site=None):
    """ Verify fido2 attestation certificate from registration data.

    Returns a list of informational messages and the certificate as PEM
    on success, so that the caller can keep a record of what it
    accepted. Raises OTPmeException on any failure.
    """
    registration = RegistrationResponse.from_dict(registration_data)
    attestation_object = registration.response.attestation_object
    # x5c contains the certificate chain (DER-encoded), x5c[0] is the attestation cert.
    x5c = attestation_object.att_stmt.get("x5c")
    if not x5c:
        msg = _("Registration data misses attestation certificate.")
        raise OTPmeException(msg)
    try:
        attestation_cert = x509.load_der_x509_certificate(x5c[0])
    except Exception as e:
        msg = _("Failed to load attestation certificate: {error}")
        msg = msg.format(error=e)
        raise OTPmeException(msg) from e
    messages = []
    subject = attestation_cert.subject.rfc4514_string()
    msg = _("Got attestation certificate: {subject}")
    msg = msg.format(subject=subject)
    messages.append(msg)
    issuer = attestation_cert.issuer.rfc4514_string()
    msg = _("Got attestation certificate issuer: {issuer}")
    msg = msg.format(issuer=issuer)
    messages.append(msg)
    # Check attestation certificate validity.
    now = datetime.now(attestation_cert.not_valid_before_utc.tzinfo)
    if attestation_cert.not_valid_before_utc > now:
        msg = _("Attestation certificate not yet valid: {not_valid_before}")
        msg = msg.format(not_valid_before=attestation_cert.not_valid_before_utc)
        raise OTPmeException(msg)
    if attestation_cert.not_valid_after_utc < now:
        msg = _("Attestation certificate not valid anymore: {not_valid_after}")
        msg = msg.format(not_valid_after=attestation_cert.not_valid_after_utc)
        raise OTPmeException(msg)
    # Try to get fido2 CA cert.
    if site is None:
        site = backend.get_object(uuid=config.site_uuid)
        if not site:
            msg = _("Failed to load site: {site_uuid}")
            msg = msg.format(site_uuid=config.site_uuid)
            raise OTPmeException(msg)
    try:
        ca_cert = site.fido2_ca_certs[issuer]
    except KeyError as err:
        msg = _("We dont have a fido2 CA cert to verify attestation certificate: {subject}: {issuer}")
        msg = msg.format(subject=subject, issuer=issuer)
        raise OTPmeException(msg) from err
    try:
        ca_cert = x509.load_pem_x509_certificate(ca_cert.encode())
    except Exception as e:
        msg = _("Failed to load fido2 CA cert: {subject}")
        msg = msg.format(subject=subject)
        raise OTPmeException(msg) from e
    # Verify signature. Left to the library, which knows how each key
    # type signs: doing it by hand with PKCS1v15 only fits an RSA CA,
    # and an EC or Ed25519 one failed with a TypeError.
    try:
        attestation_cert.verify_directly_issued_by(ca_cert)
    except Exception as e:
        msg = _("Failed to verify signature: {error}")
        msg = msg.format(error=e)
        raise OTPmeException(msg) from e
    messages.append(_("Attestation certificate verified succesfully."))
    cert_pem = attestation_cert.public_bytes(serialization.Encoding.PEM)
    return messages, cert_pem.decode()

def register():
    """ Register object. """
    register_hooks()
    register_token_type()
    register_commands("token",
                    commands,
                    sub_type="fido2",
                    sub_type_attribute="token_type")
    register_config_parameters()

def register_hooks():
    config.register_auth_on_action_hook("token", "deploy")
    config.register_auth_on_action_hook("token", "show_config_parameters")

def register_token_type():
    """ Register token type. """
    config.register_sub_object_type("token", "fido2", version=1)

def register_config_parameters():
    """ Registger config parameters. """
    # Object types our config parameters are valid for.
    object_types = [
                        'site',
                        'unit',
                        'user',
                        'token',
                    ]
    # Verify the attestation certificate of a FIDO2 token when it is
    # registered: it has to be valid and signed by one of the FIDO2 CA
    # certificates of the site (otpme-site add_fido2_ca_cert). Keys that do
    # not pass are refused (see verify_attestation_cert()).
    config.register_config_parameter(name="check_fido2_attestation_cert",
                                    ctype=bool,
                                    default_value=False,
                                    object_types=object_types)

@match_class_typing
class Fido2Token(Token):
    """ Class for fido2 tokens. """
    commands = commands
    # RFC 8176: hardware-secured key + explicit user-presence check.
    oidc_amr_values = ['hwk', 'user']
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
        self.token_type = "fido2"
        # Set password type.
        self.pass_type = "smartcard"
        # A signature over a server-issued challenge. Nothing to guess,
        # and counting would let anybody lock the account.
        self.count_fails = False
        # The credential is not discoverable: the assertion is asked
        # for by credential id from an allow-list we build, and the
        # authenticator answers without a user handle. So the key of
        # one account can answer for another, which is what a link
        # needs. fido2_auth_begin() reads the allow-list from the
        # destination for exactly this reason. A passkey cannot do it
        # -- it carries the handle it was registered with.
        self.support_links = True
        # Set default values.
        self.credential_data = None
        self.attestation_cert = None
        self.allow_offline = False
        self.offline_expiry = 0
        self.offline_unused_expiry = 0
        self.keep_session = False
        self.offline_pinnable = True
        self.uv = "preferred"
        self.hmac_supported = False
        self.rp = None
        # Hardware tokens that we can handle (e.g. on otpme-token deploy).
        self.supported_hardware_tokens = [ 'fido2' ]
        self._sub_sync_fields = {
                    'host'  : {
                        'trusted'  : [
                            "SIGNATURES",
                            ]
                        },

                    'node'  : {
                        'untrusted'  : [
                            "RP",
                            "UV",
                            "HMAC_SUPPORTED",
                            "SIGNATURES",
                            "CREDENTIAL_DATA",
                            #"ATTESTATION_CERT",
                            ]
                        },
                    }


    def _get_object_config(self):
        """ Merge token config with config from parent class. """
        token_config = {
            'RP'                        : {
                                            'var_name'      : 'rp',
                                            'type'          : str,
                                            'required'      : False,
                                        },
            'UV'                        : {
                                            'var_name'      : 'uv',
                                            'type'          : str,
                                            'required'      : False,
                                        },
            'HMAC_SUPPORTED'            : {
                                            'var_name'      : 'hmac_supported',
                                            'type'          : bool,
                                            'required'      : False,
                                        },
            'REG_STATE'                 : {
                                            'var_name'      : 'reg_state',
                                            'type'          : dict,
                                            'required'      : False,
                                        },

            'CREDENTIAL_DATA'           : {
                                            'var_name'      : 'credential_data',
                                            'type'          : str,
                                            'required'      : False,
                                        },

            'ATTESTATION_CERT'          : {
                                            'var_name'      : 'attestation_cert',
                                            'type'          : str,
                                            'required'      : False,
                                        },
            }

        # Use parent class method to merge token configs.
        return Token._get_object_config(self, token_config=token_config)

    def _get_token_data_attrs(self):
        """ Attributes copied by dump/set_token_data. """
        return [
                'rp',
                'uv',
                'hmac_supported',
                'credential_data',
                ]

    def set_variables(self):
        """ Set instance variables. """
        # Run parent class method that may override default values with those
        # read from config.
        Token.set_variables(self)

    def get_offline_config(self, second_factor_usage: bool=False):
        """ Get offline config of token. (e.g. without PIN). """
        offline_config = self.object_config.copy()
        offline_config['NEED_OFFLINE_ENCRYPTION'] = self.hmac_supported
        return offline_config

    @property
    def need_password(self):
        if self.uv == "required":
            return True
        return False

    @need_password.setter
    def need_password(self, *args, **kwargs):
        return

    def get_fido2_server(self, rp_id=None):
        if rp_id is None:
            force_fido2_rp = self.get_config_parameter("force_fido2_rp")
            if force_fido2_rp == "sso_fqdn":
                rp_id = config.site_sso_fqdn
            else:
                rp_id = config.realm
        rp_data = {"id": rp_id, "name": "OTPme RP"}
        fido2_server = Fido2Server(rp_data, attestation="direct")
        return fido2_server

    @check_acls(['edit:uv'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("change user verification to {uv}")
    def set_uv(self, uv, force: bool=False,
        callback=default_callback, **kwargs):
        if uv not in ['discouraged', 'preferred', 'required']:
            msg = _("Invalid uv: {uv}")
            msg = msg.format(uv=uv)
            return callback.error(msg)

        msg = _("Change user verification of token '{token_path}' to '{uv}'?: ")
        msg = msg.format(token_path=self.rel_path, uv=uv)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        self.uv = uv
        return self._cache(callback=callback)

    @object_lock(full_lock=True)
    @backend.transaction
    def pre_deploy(
        self,
        pre_deploy_args: Union[dict,None]=None,
        _caller: str="API",
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        ):
        """ Deploy fido2 token. """
        if pre_deploy_args is None:
            pre_deploy_args = {}
        try:
            self.uv = pre_deploy_args['uv']
        except KeyError:
            msg = _("Missing uv.")
            return callback.error(msg)
        try:
            self.hmac_supported = pre_deploy_args['hmac_supported']
        except KeyError:
            msg = _("Missing hmac_supported.")
            return callback.error(msg)
        fido2_server = self.get_fido2_server()
        user_id = config.auth_user.name.encode()
        user = {"id": user_id, "name": user_id}
        # Server: create options.
        extensions = {}
        if self.hmac_supported:
            extensions = {"hmacCreateSecret": True}
        create_options, \
        self.reg_state = fido2_server.register_begin(user,
                                user_verification=self.uv,
                                authenticator_attachment="cross-platform",
                                extensions=extensions)
        create_options_json = json.dumps(dict(create_options))
        response = {'create_options':create_options_json}
        self._cache(callback=callback)
        return callback.ok(response)

    @object_lock(full_lock=True)
    @audit_log(ignore_args=['registration_data'])
    @backend.transaction
    @object_changelog("deploy")
    def deploy(
        self,
        registration_data: str,
        _caller: str="API",
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        ):
        """ Deploy fido2 token. """
        try:
            registration_data = json.loads(registration_data)
        except Exception:
            msg = _("Failed to load registration data.")
            return callback.error(msg)
        # Set uv.
        self.set_uv(self.reg_state['user_verification'],
                    force=True,
                    callback=callback)
        # Get hmac supported.
        try:
            self.hmac_supported = registration_data['clientExtensionResults']['hmacCreateSecret']
        except KeyError:
            self.hmac_supported = False
        fido2_server = self.get_fido2_server()
        try:
            auth_data = fido2_server.register_complete(self.reg_state,
                                                    registration_data)
        except Exception as e:
            msg = _("Failed to complete registration: {error}")
            msg = msg.format(error=e)
            return callback.error(msg)
        check_attestation_cert = self.get_config_parameter("check_fido2_attestation_cert")
        if check_attestation_cert:
            try:
                info_messages, \
                attestation_cert = verify_attestation_cert(registration_data)
            except OTPmeException as e:
                return callback.error(str(e))
            for msg in info_messages:
                callback.send(msg)
            # Keep what we accepted. Without it there is no way to tell
            # afterwards which authenticator was bound here -- the
            # certificate only ever exists in the registration data,
            # which we do not keep either.
            self.attestation_cert = attestation_cert
        # The counter of the credential that was here counted its
        # assertions and nothing else. The new one starts its own count,
        # normally far below where the old one got to, so every
        # assertion of it would read as one that was already used
        # ("Already used token counter: 4 vs. 164"). Deployed again
        # means counted again.
        #
        # Here and not only on "deploy -r": a re-deploy without it keeps
        # the token object and still binds a new credential.
        self._del_token_counter()
        # Set credential data.
        self.credential_data = encode(auth_data.credential_data, "hex")
        # Bind the token to the RP the credential was registered for. This is
        # the authoritative rp.id used in the create_options (SHA256'd into the
        # authenticator's rpIdHash); it is NOT recoverable from registration_data
        # in plaintext. We take it straight from the server object so it always
        # matches what get_fido2_server() actually used. Later this lets us
        # filter a user's fido2 tokens by rp at authenticate_begin.
        self.rp = fido2_server.rp.id
        # Clear registration state.
        self.reg_state = {}
        # Gen used OTP salt.
        self.used_otp_salt = stuff.gen_secret(32)
        # Write object.
        self._cache(callback=callback)
        # Strong forensic signal: a new authenticator was bound to this
        # token. Hash the credential bytes -- the raw credential ID is
        # also a unique identifier per authenticator and should not be
        # logged in plaintext.
        cred_hash = hashlib.sha256(auth_data.credential_data).hexdigest()[:16]
        actor = None
        try:
            if config.auth_token:
                actor = config.auth_token.rel_path
        except Exception:
            pass
        emit_audit("Crypto", "fido2_credential_added",
                   actor=actor,
                   token=self.rel_path,
                   user=getattr(self, 'owner_name', None),
                   credential_fingerprint=cred_hash,
                   uv=self.uv,
                   hmac_supported=self.hmac_supported,
                   attestation_checked=bool(check_attestation_cert))
        msg = _("Fido2 token deployed successful.")
        return callback.ok(msg)

    @check_acls(['test'])
    def test(
        self,
        force: bool=False,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Test token authentication. """
        credential_data = decode(self.credential_data, "hex")
        credentials = [AttestedCredentialData(credential_data)]
        fido2_server = self.get_fido2_server()
        request_options, \
        self.auth_state = fido2_server.authenticate_begin(credentials,
                                                    user_verification=self.uv)
        request_options_json = json.dumps(dict(request_options))
        smartcard_data = {
                    'rp'                : self.rp,
                    'token_path'        : self.rel_path,
                    'pass_required'     : self.need_password,
                    'request_options'   : request_options_json,
                    }
        # Do smartcard authentication on client.
        auth_response = callback.scauth(smartcard_type="fido2",
                                smartcard_data=smartcard_data)
        try:
            auth_response = json.loads(auth_response)
        except Exception:
            msg = _("Failed to decode auth response.")
            return callback.error(msg)
        # The client answers a test over the tagged challenge, see
        # smartcard/fido2.tag_request_options().
        auth_state = dict(self.auth_state)
        challenge = tag_test_challenge(auth_state['challenge'])
        auth_state['challenge'] = fido2_challenge(challenge)
        try:
            fido2_server.authenticate_complete(auth_state,
                                                credentials,
                                                auth_response)
        except Exception as e:
            msg = _("Token verification failed: {path}: {e}")
            msg = msg.format(path=self.rel_path, e=e)
            return callback.error(msg)
        # Check fido2 counter.
        parsed = AuthenticationResponse.from_dict(auth_response)
        counter = parsed.response.authenticator_data.counter
        last_counter = self.get_token_counter()
        # W3C WebAuthn §6.1.1: an authenticator that does not implement
        # a signature counter MUST emit ``counter=0`` on every assertion.
        # In that case there is nothing to compare against (Apple
        # Passkeys, iCloud Keychain, some platform authenticators);
        # accept the assertion and do not persist a counter so the same
        # token can keep authenticating.
        if counter == 0 and last_counter <= 0:
            pass
        elif counter <= last_counter:
            msg = _("Token verification failed: Already used token counter: {counter} vs. {last_counter}")
            msg = msg.format(counter=counter, last_counter=last_counter)
            return callback.error(msg)
        else:
            self._add_token_counter(token_counter=counter)
        msg = _("Token verified successful: {rel_path}")
        msg = msg.format(rel_path=self.rel_path)
        return callback.ok(msg)

    def verify(
        self,
        smartcard_data: dict,
        **kwargs,
        ):
        """ Verify signature. """
        if not smartcard_data:
            return None
        self.auth_state = smartcard_data['auth_state']
        auth_response = smartcard_data['auth_response']
        try:
            auth_response = json.loads(auth_response)
        except Exception:
            log_msg = _("Failed to decode auth response.", log=True)[1]
            logger.warning(log_msg)
            return False
        credential_data = decode(self.credential_data, "hex")
        credentials = [AttestedCredentialData(credential_data)]
        try:
            parsed = AuthenticationResponse.from_dict(auth_response)
        except Exception as e:
            log_msg = _("Token verification failed: {path}: {e}", log=True)[1]
            log_msg = log_msg.format(path=self.rel_path, e=e)
            logger.warning(log_msg)
            return False
        # The assertion of another token of the user. AuthHandler tries
        # them one by one, so this is "try the next one", no failure.
        if parsed.raw_id != credentials[0].credential_id:
            log_msg = _("Assertion is not for this token: {path}", log=True)[1]
            log_msg = log_msg.format(path=self.rel_path)
            logger.debug(log_msg)
            return False
        fido2_server = self.get_fido2_server(self.rp)
        try:
            fido2_server.authenticate_complete(self.auth_state,
                                                credentials,
                                                auth_response)
        except Exception as e:
            log_msg = _("Token verification failed: {path}: {e}", log=True)[1]
            log_msg = log_msg.format(path=self.rel_path, e=e)
            logger.warning(log_msg)
            return False
        # Check fido2 counter.
        counter = parsed.response.authenticator_data.counter
        last_counter = self.get_token_counter()
        # W3C WebAuthn §6.1.1: counter=0 means the authenticator does
        # not implement a counter (Apple Passkeys, iCloud Keychain,
        # some platform authenticators). Accept without persisting so
        # subsequent assertions from the same token still pass.
        if counter == 0 and last_counter <= 0:
            pass
        elif counter <= last_counter:
            log_msg = _("Token verification failed: Already used token counter: {counter} vs. {last_counter}", log=True)[1]
            log_msg = log_msg.format(counter=counter, last_counter=last_counter)
            logger.warning(log_msg)
            return False
        else:
            self._add_token_counter(token_counter=counter)
        return True

    @object_lock(full_lock=True)
    def _add(
        self,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Add a fido2 token. """
        # Add counter hash salt.
        self.used_otp_salt = stuff.gen_secret(32)
        if _caller == "CLIENT":
            return_message = _("NOTE: You have to deploy this fido2 token to make it usable.")
            callback.send(return_message)
            return self._cache(callback=callback)
        return self._cache(callback=callback)

    def show_config(self, callback: JobCallback=default_callback, **kwargs):
        """ Show token config. """
        if not self.verify_acl("view_public:object"):
            msg = denied_msg(self, "view_public:object")
            return callback.error(msg, exception=PermissionDenied)

        lines = []

        lines.append(f'UV="{self.uv}"')
        lines.append(f'RP="{self.rp}"')
        lines.append(f'HMAC_SUPPORTED="{self.hmac_supported}"')

        if self.verify_acl("view:credential_data"):
            lines.append(f'CREDENTIAL_DATA="{self.credential_data}"')
        else:
            lines.append('CREDENTIAL_DATA=""')

        if self.verify_acl("view:attestation_cert"):
            lines.append(f'ATTESTATION_CERT="{self.attestation_cert}"')
        else:
            lines.append('ATTESTATION_CERT=""')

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

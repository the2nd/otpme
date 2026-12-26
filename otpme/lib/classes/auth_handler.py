# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import jwt
from otpme.lib import slp
from otpme.lib import sotp
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import otpme_pass
from otpme.lib import connections
from otpme.lib.audit import emit_audit
from otpme.lib.humanize import units
from otpme.lib.encryption import kex
from otpme.lib.encoding.base import decode
from otpme.lib.classes.session import Session
from otpme.lib.daemon.scriptd import run_script

from otpme.lib.exceptions import *

user_blocked_cache = {}

_site_key_cache = {"uuid": None, "pem": None, "key": None}

def preload_site_key():
    """ Load site RSA key into module cache (call from authd parent before fork).

    Read again when the site has another key (otpme-site renew_cert
    --key). It was kept for as long as authd ran: authd signed and
    decrypted with the old key while everything else had the new one.
    Only the PEM is compared, loading the key is what costs. """
    my_site = backend.get_object(object_type="site", uuid=config.site_uuid)
    if _site_key_cache["uuid"] == config.site_uuid \
    and _site_key_cache["key"] is not None \
    and _site_key_cache["pem"] == my_site.key:
        return _site_key_cache["key"]
    _site_key_cache["key"] = my_site._key
    _site_key_cache["pem"] = my_site.key
    _site_key_cache["uuid"] = config.site_uuid
    return _site_key_cache["key"]

class AuthHandler(object):
    """ Authenticate user, do session creation etc. """
    def __init__(self):
        # Load JWT signing key (cached per process).
        try:
            self.site_key
        except AttributeError:
            self.site_key = preload_site_key()

        self.logger = config.logger

        self.valid_auth_modes = [ 'static', 'otp', 'ssh', 'smartcard', 'tiqr', 'auto' ]

        # Log method that is used for failed requests (e.g. AUTH_FAILED)
        self.error_log_method = self.logger.warning

    def link_counts_fails(self, token):
        """ Does a link token count failed logins? When the token it
        points to does, of our site or another one: the link itself has
        no secret (count_fails False). """
        try:
            dst_token = token.dst_token
        except Exception as e:
            log_msg = _("Failed to get destination token: {token}: {e}", log=True)[1]
            log_msg = log_msg.format(token=token.rel_path, e=e)
            self.logger.warning(log_msg)
            return False
        if not dst_token:
            return False
        return bool(dst_token.count_fails)

    def given_token_counts_fails(self, token):
        """ Does a failed login with the given token of the request
        (user_token) count? Only where somebody who got this far has
        something to guess: the PIN of a tiqr token, see self.tiqr_pin,
        and the OTP of an otp_push token, see self.otp_push_id. The other given tokens answer a challenge.

        The answer of a tiqr token is checked before it gets here, and a
        wrong one is counted there (_count_tiqr_wrong_response() in
        auth1.py). """
        verify_token = token
        if token.destination_token:
            verify_token = token.dst_token
        if not verify_token:
            return False
        if verify_token.pass_type == "tiqr":
            return bool(self.tiqr_pin)
        if verify_token.pass_type == "otp_push":
            return bool(self.otp_push_id)
        return False

    def get_one_iter_hash(self, password, quiet=False):
        """ Get (insecure) one iteration password hash. """
        x_hash = stuff.get_one_iter_hash(self.user.name,
                                        password,
                                        quiet=quiet)
        return x_hash

    def gen_pass_hash(self, hash_type=None, hash_params=None):
        """ Gen password hash and handle caching for performance reasons. """
        # Without password we cannot create a hash.
        if not self.password:
            return
        if hash_params is None:
            hash_params = self.pass_hash_params
        if hash_params is None:
            if hash_type is None:
                hash_type = self.auth_group.get_config_parameter('session_hash_type')
        # Generate NT hash.
        if not self.nt_hash:
            self.nt_hash = stuff.gen_nt_hash(self.password)

        if self.auth_type == "mschap":
            self.password_hash = self.nt_hash
            return

        # Create password_hash for clear-text requests. Its at
        # least needed to count failed logins.
        hash_data = otpme_pass.gen_pass_hash(username=self.user.name,
                                            password=self.password,
                                            hash_args=hash_params,
                                            hash_type=hash_type,
                                            quiet=False)
        password_hash = hash_data.pop('hash')
        hash_params = hash_data.pop('hash_args')
        # Finally set password hash.
        self.password_hash = password_hash
        self.pass_hash_params = hash_params

    def get_vlan(self, config_object):
        """ Get the VLAN to return in the rlm_python module.

        The "vlans" config parameter stores the VLAN objects UUIDs, so read
        it unresolved (the getter would give us the human readable paths) and
        ask the VLAN object for the value to put on the wire.

        An object may have a VLAN of more than one site assigned (one per
        site), because the object may be used at more than one site (e.g.
        users created on the master site only, while each site runs its own
        VLANs). We are the site serving this RADIUS request, so our own VLAN
        is the one to use. Which of the others we may hand out, and in which
        order we try them, is decided by our "vlan_trusts" config parameter.
        """
        from otpme.lib.classes.vlan import get_member_vlan
        from otpme.lib.classes.vlan import get_vlan_trusts
        # A VLAN of ours naming the object wins over anything the object
        # names itself: the assignment was made on our site, for our
        # network, so there is nothing to weigh against another site's
        # wishes -- and it lets a site do all of its assignments without
        # touching objects owned somewhere else.
        member_vlan = get_member_vlan(config_object.uuid, config_object.type)
        if member_vlan:
            return member_vlan.get_vlan()
        vlans = config_object.get_config_parameter("vlans",
                                                apply_getter=False)
        if not vlans:
            return
        site_vlans = self.get_site_vlans(config_object, vlans)
        if not site_vlans:
            return
        # Our own VLAN wins.
        try:
            vlan = site_vlans[config.site_uuid]
        except KeyError:
            pass
        else:
            return vlan.get_vlan()
        # No VLAN of our own site: the order of our trusts decides which of
        # the remaining ones we hand out.
        for trust_vlan_site_uuid, trust_vlan_uuid in get_vlan_trusts(config.site_uuid,
                                                        config_object.site_uuid):
            for vlan in site_vlans.values():
                if trust_vlan_site_uuid is not None:
                    if trust_vlan_site_uuid != vlan.site_uuid:
                        continue
                    if trust_vlan_uuid is not None:
                        if trust_vlan_uuid != vlan.uuid:
                            continue
                return vlan.get_vlan()
        log_msg = _("Ignoring VLANs assigned to {object_id}: none of our site and none we hand out for its site.", log=True)[1]
        log_msg = log_msg.format(object_id=config_object.oid)
        self.logger.debug(log_msg)
        return

    def get_site_vlans(self, config_object, vlans):
        """ Get the assigned VLANs (that we may use) by site UUID. """
        from otpme.lib.classes.vlan import site_allows_vlan
        site_vlans = {}
        for vlan_uuid in vlans:
            vlan = backend.get_object(object_type="vlan", uuid=vlan_uuid)
            if not vlan:
                log_msg = _("Ignoring unknown VLAN assigned to {object_id}: {vlan_uuid}", log=True)[1]
                log_msg = log_msg.format(object_id=config_object.oid,
                                        vlan_uuid=vlan_uuid)
                self.logger.warning(log_msg)
                continue
            if not vlan.enabled:
                log_msg = _("Ignoring disabled VLAN assigned to {object_id}: {vlan}", log=True)[1]
                log_msg = log_msg.format(object_id=config_object.oid,
                                        vlan=vlan.oid)
                self.logger.warning(log_msg)
                continue
            # The VLAN is switched in our network, so we are the site that
            # decides whether we hand it out for an object of that site.
            # Without this a site holding the users (e.g. the master site)
            # could put them into any VLAN of our network.
            if not site_allows_vlan(config.site_uuid,
                                    config_object.site_uuid,
                                    vlan.site_uuid,
                                    vlan.uuid):
                log_msg = _("Ignoring VLAN assigned to {object_id} by untrusted site: {vlan}", log=True)[1]
                log_msg = log_msg.format(object_id=config_object.oid,
                                        vlan=vlan.oid)
                self.logger.warning(log_msg)
                continue
            if vlan.site_uuid in site_vlans:
                # The setter enforces one VLAN per site, so this can only
                # happen if the assignment was made before that rule or
                # written by hand.
                log_msg = _("Ignoring additional VLAN assigned to {object_id}: {vlan}", log=True)[1]
                log_msg = log_msg.format(object_id=config_object.oid,
                                        vlan=vlan.oid)
                self.logger.warning(log_msg)
                continue
            site_vlans[vlan.site_uuid] = vlan
        return site_vlans

    def verify_session(self, session, **kwargs):
        """ Try to verify session. """
        # Try to verify session:
        verify_response = session.verify(auth_type=self.auth_type, **kwargs)
        session_status = verify_response['status']
        if session_status is None:
            return session_status

        # Session verified successful.
        request_type = verify_response['type']
        if request_type == "auth":
            log_msg = _("Authentication parameters of request matching session '{session_name}'.", log=True)[1]
            log_msg = log_msg.format(session_name=session.name)
            self.logger.debug(log_msg)
            # If we found a session that matches this authentication request set
            # auth_session.
            self.auth_session = session
            # If we have a session no need to create a new one. A portal
            # login gets one of its own all the same: this one is not
            # bound to its JWT (e.g. a child session, if the SSO
            # accessgroup is a child of another one).
            if self.auth_session.access_group == self.access_group:
                if not self.sso_challenge:
                    self.create_sessions = False
            # Set password hash from matched session hash.
            self.password_hash = session.pass_hash
            if self.auth_type == "mschap":
                # Set NT_KEY
                self.nt_key = verify_response['nt_key']
            return session_status

        # Found SLP.
        if request_type == "logout":
            log_msg = _("This is a logout request for session '{session_name}'.", log=True)[1]
            log_msg = log_msg.format(session_name=session.name)
            self.logger.debug(log_msg)
            # Set this is a session logout-request.
            self.session_logout = True
            # If we found a session that matches this authentication request set
            # auth_session.
            self.auth_session = session
            # If we have a session no need to create a new one.
            self.create_sessions = False
            # Set auth_slp which will be used later (log auth data).
            self.auth_slp = verify_response['slp']
            if self.auth_type == "mschap":
                # Set NT hash of SLP.
                self.password_hash = verify_response['slp_hash']
                # Set NT_KEY.
                self.nt_key = verify_response['nt_key']
                # Gen one iter hash used to add SLP to used list.
                self.one_iter_hash = self.get_one_iter_hash(self.auth_slp)
            else:
                self.password_hash = self.one_iter_hash
            return session_status

        # Found for SRP.
        if request_type == "refresh":
            log_msg = _("This is a refresh request for session '{session_name}'.", log=True)[1]
            log_msg = log_msg.format(session_name=session.name)
            self.logger.debug(log_msg)
            # Set this is a session logout-request:
            self.session_refresh = True
            # If we found a session that matches this authentication request set
            # auth_session.
            self.auth_session = session
            # If we have a session no need to create a new one.
            self.create_sessions = False
            # Set auth_srp which will be used later (log auth data!)
            self.auth_srp = verify_response['srp']
            if self.auth_type == "mschap":
                # Set SRP password hash.
                self.password_hash = verify_response['srp_hash']
                # Set NT_KEY.
                self.nt_key = verify_response['nt_key']
            else:
                self.password_hash = self.one_iter_hash
            return session_status

        # Found SOTP.
        if request_type == "reauth":
            # For MSCHAP requests we can now check for an already used SOTP.
            if self.auth_type == "mschap":
                # Get SOTP.
                self.auth_sotp = verify_response['sotp']
                # Gen one iter hash used to add SOTP to used list.
                self.one_iter_hash = self.get_one_iter_hash(self.auth_sotp)
                # Set NT hash from SOTP.
                self.password_hash = verify_response['sotp_hash']
                # Set NT_KEY
                self.nt_key = verify_response['nt_key']
                # If we found an already used SOTP and this sessions is the
                # REALM session, authentication is not done but also not failed
                # because one of the child sessions may have been created by
                # this SOTP.
                if session.access_group == config.realm_access_group:
                    if self.user.is_used_sotp(hash=self.one_iter_hash):
                        return None

            if self.auth_type == "clear-text":
                # For session childs with SOTP reauth we use a one iteration hash.
                self.password_hash = self.one_iter_hash

            log_msg = _("Found valid REALM session '{session_name}' for this request (SOTP).", log=True)[1]
            log_msg = log_msg.format(session_name=session.name)
            self.logger.debug(log_msg)

            self.found_sotp = True
            # Add SOTP to list of users used SOTPs.
            self.user.add_used_sotp(hash=self.one_iter_hash)
            # Set auth session if we found an SOTP.
            self.auth_session = session
            # Update session (e.g. last used timestamp).
            self.update_session(session)
            # No need to create a session on reauth via SOTP with REALM
            # accessgroup.
            if self.access_group == config.realm_access_group:
                self.create_sessions = False
            return session_status

        # Session renegotiation.
        if request_type.startswith("reneg_"):
            # Set reneg type.
            self.reneg_type = request_type
            # Set auth session if we found an SOTP.
            self.auth_session = session
            # If we have a session no need to create a new one.
            self.create_sessions = False
            # Set password hash.
            self.password_hash = self.one_iter_hash
            return session_status

        # Default should be None -> session does not match request.
        return None

    def verify_auth_token(self):
        """ Make sure token is valid (e.g. group membership etc.) """
        # Check if auth token is in list of users tokens.
        if self.auth_token.uuid not in self.user.tokens:
            # We found a token which is not in list of user tokens. This should
            # normally not happen and is probably a configuration error.
            log_msg = _("Auth token '{token_name}' is not in token list of user '{user_name}'.", log=True)[1]
            log_msg = log_msg.format(token_name=self.auth_token.name, user_name=self.user.name)
            self.logger.error(log_msg)
            # If token is not in list of user tokens we fail.
            self.auth_failed = True
            self.auth_message = "AUTH_CONFIG_ERROR"
            return

        log_msg = _("Token '{token_name}' used at login is a token of user '{user_name}'.", log=True)[1]
        log_msg = log_msg.format(token_name=self.auth_token.name, user_name=self.user.name)
        self.logger.debug(log_msg)

        # Make sure we use the destination token for linked tokens.
        if self.auth_token.destination_token:
            # Once: the property asks the backend on every access.
            dst_token = self.auth_token.dst_token
            if dst_token:
                self.verify_token = dst_token
            else:
                log_msg = _("Token '{token_name}' is missing its destination token.", log=True)[1]
                log_msg = log_msg.format(token_name=self.auth_token.name)
                self.logger.error(log_msg)
                # If redirected token is missing its destination token we must
                # fail. This should normally not happen and is probably a
                # configuration error.
                self.auth_failed = True
                self.auth_message = "AUTH_CONFIG_ERROR"
                return
        else:
            self.verify_token = self.auth_token

        # We want to allow a session logout even if the token used at login is
        # disabled now.
        if not self.session_logout:
            if not self.auth_token.enabled:
                log_msg = _("Token '{token_name}' is disabled. Authentication will fail.", log=True)[1]
                log_msg = log_msg.format(token_name=self.auth_token.name)
                self.logger.debug(log_msg)
                self.auth_message = "AUTH_TOKEN_DISABLED"
                self.auth_failed = True
                self.count_fails = False
                return
            if not self.verify_token.enabled:
                log_msg = _("Token '{token_path}' is disabled. Authentication will fail.", log=True)[1]
                log_msg = log_msg.format(token_path=self.verify_token.rel_path)
                self.logger.debug(log_msg)
                self.auth_message = "AUTH_TOKEN_DISABLED"
                self.auth_failed = True
                self.count_fails = False
                return

        if self.require_sotp_auth and not self.found_sotp:
            log_msg = _("SOTP auth required and not SOTP found. Auth will fail.", log=True)[1]
            self.logger.warning(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_FAILED"
            return

        # Make sure login to child accessgroups of SSO accessgroup are not allowed
        # if the token is assigned to the SSO accessgroup.
        master_group = self.auth_group.get_master_group()
        if not self.found_sotp and not self.auth_session:
            if master_group:
                # Whose assignment this is asks about the token that was
                # used here, not about the one holding the secret: a
                # link is what gets assigned to our accessgroups, and
                # what the destination is assigned to is a matter for
                # the site that owns it. Same as the accessgroup check
                # further down.
                if master_group.name == config.sso_access_group:
                    if self.auth_token.uuid in master_group.tokens:
                        log_msg = _("Token {token} is assigned to SSO accessgroup. Auth will fail.", log=True)[1]
                        log_msg = log_msg.format(token=self.auth_token.rel_path)
                        self.logger.warning(log_msg)
                        self.auth_failed = True
                        self.count_fails = False
                        self.auth_message = "AUTH_FAILED"
                        return

        # Check token policies. Of the token used here, same as in
        # verify_user_token(): the policies of a destination token
        # belong to the site that owns it, ours are the ones on the
        # link.
        if self.check_policies:
            try:
                self.auth_token.run_policies("authenticate")
            except PolicyException as e:
                log_msg = str(e)
                self.logger.warning(log_msg)
                self.auth_failed = True
                self.count_fails = False
                self.auth_message = "AUTH_DENIED_BY_POLICY"
                return
            except Exception as e:
                config.raise_exception()
                log_msg = _("Internal server error", log=True)[1]
                log_msg = f"{log_msg}: {e}"
                self.logger.critical(log_msg)
                self.auth_failed = True
                self.count_fails = False
                self.auth_message = "AUTH_INTERNAL_SERVER_ERROR"
                return

        # We want to allow a session logout even if the token used at login is
        # not allowed for login anymore (e.g. daemon settings changed).
        if not self.session_logout:
            if self.allowed_token_types \
            and not self.verify_token.token_type in self.allowed_token_types:
                log_msg = _("Token '{token_name}' is not a valid token type for this request. Authentication will fail.", log=True)[1]
                log_msg = log_msg.format(token_name=self.auth_token.name)
                self.logger.debug(log_msg)
                self.auth_failed = True
                self.auth_message = "AUTH_SESSION_INVALID_TOKEN_TYPE"
                self.count_fails = False
                return

            if self.require_pass_types \
            and not self.verify_token.pass_type in self.require_pass_types:
                log_msg = _("Token '{token_name}' pass type is not valid for this request. Authentication will fail.", log=True)[1]
                log_msg = log_msg.format(token_name=self.auth_token.name)
                self.logger.debug(log_msg)
                self.auth_failed = True
                self.auth_message = "AUTH_SESSION_INVALID_TOKEN_PASS_TYPE"
                self.count_fails = False
                return

        # Check if token is valid for the accessgroup.
        if not self.session_logout:
            check_parent_groups = True
            if master_group:
                # For SSO accessgroup access should not be inherited from SSO accessgroup
                # because we use access to child accessgroups to show/hide apps in SSO portal.
                if master_group.name == config.sso_access_group:
                    check_parent_groups = False
            if not self.auth_group.is_assigned_token(self.auth_token.uuid,
                                                    check_parent_groups=check_parent_groups):
                log_msg = _("Verification failed because token is not valid for accessgroup '{access_group}'.", log=True)[1]
                log_msg = log_msg.format(access_group=self.access_group)
                self.logger.warning(log_msg)
                self.auth_failed = True
                self.count_fails = False
                self.auth_message = "AUTH_NO_VALID_ACCESSGROUP"
                return

    def verify_session_token(self, session):
        """ Make sure session token is valid for this request. """
        # Create token instance.
        token = backend.get_object(object_type="token",
                                uuid=session.auth_token,
                                realm=self.user.realm,
                                site=self.user.site,
                                run_policies=True,
                                _no_func_cache=True)
        if not token:
            log_msg = _("WARNING: Token '{auth_token}' does not exists anymore. Maybe it was deleted while this sessions exists?", log=True)[1]
            log_msg = log_msg.format(auth_token=session.auth_token)
            self.logger.error(log_msg)
            # If the token for this session does not exist anymore auth must
            # fail.
            self.auth_failed = True
            self.auth_message = "AUTH_TOKEN_UNKNOWN"
            return

        # Set auth token from session.
        self.auth_token = token

        # Get VLAN.
        if self.auth_token.support_dot1x:
            if self.auth_client and self.auth_client.dot1x_auth:
                self.vlan = self.get_vlan(self.auth_token)

        if self.found_sotp:
            config.auth_type = "sotp"
        else:
            config.auth_type = "session"

        # On session logout we are done here.
        if self.session_logout:
            return

        # Verify auth token.
        if not self.auth_failed:
            self.verify_auth_token()
        if self.auth_failed:
            return

    def update_session(self, session):
        """ Update session. """
        # A logout request: authenticate() deletes the session right
        # after verify_user_sessions(), nothing to update.
        if self.session_logout:
            return

        # If this is a refresh-request...
        if self.session_refresh:
            # Set auth_failed because we dont want to allow logins using SRPs
            self.auth_failed = True
            log_msg = _("Session refresh request. Updating Session '{session_name}'", log=True)[1]
            log_msg = log_msg.format(session_name=session.name)
            self.logger.debug(log_msg)
            self.auth_message = "AUTH_SESSION_REFRESH"
            # Update session last used timestamp.
            self.auth_session.update_last_used_time(update_child_sessions=True)
            # On session refresh authentication fails but the action was
            # successful. Thus loglevel INFO is sufficient.
            self.error_log_method = self.logger.info
            # Session update done.
            return

        if self.session_reneg:
            if self.reneg_type == "reneg_start":
                self.auth_message = "AUTH_SESSION_RENEG_START"
            else:
                self.auth_message = "AUTH_SESSION_RENEG_DONE"
            # Session renegotiation must return AUTH_OK.
            self.auth_status = True
            self.auth_failed = False
            # Update session last used timestamp.
            self.auth_session.update_last_used_time(update_child_sessions=True)
            return

        # If authentication is not already failed update session.
        if not self.auth_failed:
            # If this is a authentication request (not refresh and not logout)
            # set auth_status True.
            self.auth_status = True
            # If we found a SOTP we should not count up the login counter.
            if self.found_sotp:
                self.auth_message = "AUTH_OK_SOTP"
            else:
                self.auth_message = "AUTH_OK_SESSION"
            # Update session last used timestamp.
            self.auth_session.update_last_used_time(update_child_sessions=False)
            return

    def verify_user_sessions(self):
        """ Verify user sessions. """
        if not self.password:
            if not self.response:
                return
        return_attributes = ['uuid', 'session_id', 'accessgroup']
        # Get REALM sessions for this user.
        result = backend.search(object_type="accessgroup",
                                attribute="name",
                                value=config.realm_access_group,
                                realm=config.realm,
                                site=config.site,
                                return_type="uuid")
        realm_access_group_uuid = result[0]
        user_realm_sessions = backend.get_sessions(user=self.user.uuid,
                                    access_group=realm_access_group_uuid,
                                    return_attributes=return_attributes)
                                    # We have to check all sessions here because
                                    # e.g. a smartcard session will do SOTP auth
                                    # when connecting to mgmtd.
                                    #session_type=self.auth_type)

        # Get realm sessions that have the requested accessgroup as child.
        verify_sessions = []
        realm_session_ids = []
        realm_sessions_childs = []
        for session_uuid in user_realm_sessions:
            # Get session instance.
            session_id = user_realm_sessions[session_uuid]['session_id'][0]
            session = backend.get_object(object_type="session",
                                        uuid=session_uuid)
            if not session:
                continue
            realm_session_ids.append(session_id)
            # Add realm session childs to list.
            realm_sessions_childs += session.child_sessions
            session_ag_uuid = user_realm_sessions[session_uuid]['accessgroup'][0]
            session_ag = backend.get_object(uuid=session_ag_uuid)
            session_ag_childs = session_ag.childs(recursive=True)
            if self.auth_group.uuid != session_ag.uuid:
                if self.auth_group.name not in session_ag_childs:
                    continue
            verify_sessions.append(session)

        # Get sessions for the master group.
        master_group = self.auth_group.get_master_group()
        session_masters = []
        session_master_childs = []
        if master_group:
            master_sessions = backend.get_sessions(user=self.user.uuid,
                                                access_group=master_group.uuid,
                                                return_attributes=return_attributes)
                                                # We have to check all sessions here because
                                                # e.g. a smartcard session will do SOTP auth
                                                # when connecting to mgmtd.
                                                #session_type=self.auth_type)
            for session_uuid in master_sessions:
                # Get session instance.
                session_id = master_sessions[session_uuid]['session_id'][0]
                session = backend.get_object(object_type="session",
                                            uuid=session_uuid)
                if not session:
                    continue
                if session in verify_sessions:
                    continue
                verify_sessions.append(session)
                session_masters.append(session)
                session_master_childs += session.child_sessions

        # Get sessions for this user/accessgroup.
        if self.verify_sessions and self.auth_group.uuid != realm_access_group_uuid:
            group_session_ids = backend.get_sessions(user=self.user.uuid,
                                            access_group=self.auth_group.uuid,
                                            return_attributes=return_attributes)
                                            # We have to check all sessions here because
                                            # e.g. a smartcard session will do SOTP auth
                                            # when connecting to mgmtd.
                                            #session_type=self.auth_type)
            # For clear-text requests we have to check JWT sessions too because
            # this may be an SLP request for a JWT session.
            if self.auth_type == "clear-text":
                jwt_sessions = backend.get_sessions(user=self.user.uuid,
                                                access_group=self.auth_group.uuid,
                                                return_attributes=return_attributes,
                                                session_type="jwt")
                for x in jwt_sessions:
                    group_session_ids[x] = jwt_sessions[x]
            for session_uuid in group_session_ids:
                # Get session instance.
                session_id = group_session_ids[session_uuid]['session_id'][0]
                session = backend.get_object(object_type="session",
                                            uuid=session_uuid)
                if not session:
                    continue
                if session in verify_sessions:
                    continue
                verify_sessions.append(session)
                if session.uuid not in realm_sessions_childs:
                    continue
                realm_session_ids.append(session.session_id)

        if not verify_sessions:
            log_msg = _("No session found for this request.", log=True)[1]
            self.logger.debug(log_msg)

        # Check users sessions.
        processed_sessions = []
        for session in verify_sessions:
            if session.uuid in processed_sessions:
                continue
            processed_sessions.append(session.uuid)

            check_for_used_sotp = False
            if session.session_id in realm_session_ids:
                check_for_used_sotp = True
            if session in session_masters:
                check_for_used_sotp = True
            if self.allow_sotp_reuse:
                check_for_used_sotp = False

            if check_for_used_sotp:
                # For clear-text sessions we can check for an already used
                # SOTP before verifying the session.
                if self.auth_type == "clear-text":
                    # If we found an already used SOTP there is no need to
                    # check tis REALM session again. But we have to check if
                    # the child session this OTP created still exists and
                    # must be verified. We can NOT use self.check_used()
                    # here because this will make this request fail.
                    if self.user.is_used_sotp(hash=self.one_iter_hash):
                        continue

            log_msg = _("Verifying session '{session_name}'.", log=True)[1]
            log_msg = log_msg.format(session_name=session.name)
            self.logger.debug(log_msg)

            check_sotp = False
            password_hash = None
            if session.session_id in realm_session_ids:
                # We use just one iteration for SOTPs because of performance
                # reasons (e.g. login and session renegotiation). This should
                # not be a problem because everyone with access to the OTPme
                # server can still do bad stuff and the RSP itself changes on
                # each login or renegotiation.
                password_hash = self.one_iter_hash
                if session.access_group == config.realm_access_group:
                    check_auth = False
                    check_sotp = True
                    # No need to check for session renegotiation with MSCHAP
                    # requests.
                    if self.auth_type == "mschap":
                        do_reneg = False
                    else:
                        do_reneg = True
                else:
                    check_auth = True
                    check_sotp = False
                    do_reneg = False
            else:
                do_reneg = False
                check_auth = True
                check_sotp = False
                if self.access_group == config.sso_access_group:
                    check_sotp = True
                if master_group:
                    if master_group.name == config.sso_access_group:
                        check_sotp = True
                        # For SSO session childs we use the one iter hash
                        # because it was created by an SOTP.
                        if session.uuid in session_master_childs:
                            password_hash = self.one_iter_hash
                if not password_hash:
                    if not self.password_hash:
                        self.gen_pass_hash(hash_params=session.pass_hash_params)
                    password_hash = self.password_hash

            if self.check_sotp is None:
                self.check_sotp = check_sotp

            if self.session_reneg is not None:
                do_reneg = self.session_reneg

            kwargs = {
                'do_reneg'          : do_reneg,
                'reneg_salt'        : self.reneg_salt,
                'rsp_hash_type'     : self.rsp_hash_type,
                'check_auth'        : check_auth,
                'check_sotp'        : self.check_sotp,
                'password'          : self.password,
                'password_hash'     : password_hash,
                'challenge'         : self.challenge,
                'response'          : self.response,
                }

            if self.sotp_ag_auth is None:
                if self.access_group != config.realm_access_group:
                    self.sotp_ag_auth = True
            if self.sotp_ag_auth:
                kwargs['auth_ag'] = self.access_group
            if self.share:
                kwargs['auth_share'] = self.share
            # Try to verify session.
            if self.verify_session(session, **kwargs) is not None:
                if self.auth_session.authorize_host is not None:
                    self.authorize_host = self.auth_session.authorize_host
                self.verify_session_token(session)
                self.update_session(session)
                self.request_cacheable = True
                break

    def logout_user_session(self, slp):
        """ Try to logout old session by given SLP. """
        log_msg = _("Trying to logout old user session...", log=True)[1]
        self.logger.debug(log_msg)
        # Make sure SLP is string.
        slp = str(slp)
        # Get sessions for this user.
        user_sessions = backend.get_sessions(user=self.user.uuid,
                                access_group=self.auth_group.uuid)
        for session_uuid in user_sessions:
            # Get session instance.
            session = backend.get_object(object_type="session",
                                        uuid=session_uuid)
            if not session:
                continue
            # The SLP is a clear-text password whatever the new login
            # was made with: verify() skips a smartcard, ssh or tiqr
            # request, and the old session stayed.
            verify_response = session.verify(auth_type="clear-text",
                                             password=slp,
                                            check_auth=False,
                                            check_srp=False,
                                            do_reneg=False,
                                            check_sotp=False,
                                            check_slp=True)

            session_status = verify_response['status']
            if session_status is None:
                continue

            request_type = verify_response['type']
            # Found SLP.
            if request_type == "logout":
                # Delete session if it matches the given SLP. A failure
                # is logged by delete_logout_session(); the new login
                # is a session of its own and goes on.
                delete_failed = self.delete_logout_session(session)
                if not delete_failed:
                    log_msg = _("Logged out old user session: {session_name}", log=True)[1]
                    log_msg = log_msg.format(session_name=session.name)
                    self.logger.debug(log_msg)
                return session_status

    def delete_logout_session(self, session):
        """ Delete the session of a logout. Returns why it failed, or
        None.

        Session.delete() raises, or gives back what callback.error()
        gives back: False with the default callback. Both are a session
        that is still there -- with its OIDC sessions -- and are logged
        and go to the audit log. """
        try:
            result = session.delete(force=True, recursive=True,
                        verify_acls=False,
                        skip_backchannel_client=self.oidc_skip_backchannel_client,
                        skip_backchannel=self.oidc_skip_backchannel)
        except Exception as e:
            reason = str(e) or e.__class__.__name__
        else:
            if result:
                return None
            reason = "delete returned no success"
        log_msg = _("Failed to remove session on logout: {session_name}: {error}", log=True)[1]
        log_msg = log_msg.format(session_name=session.name, error=reason)
        self.logger.warning(log_msg)
        emit_audit("Session", "logout_failed",
                   level='warning',
                   type=session.session_type,
                   session=session.session_id,
                   user=session.username,
                   ag=session.access_group,
                   client=session.client,
                   reason=reason)
        return reason

    def check_used(self):
        """ Verify request password against already used SOTPs. """
        # Without password we cannot check.
        if not self.password:
            return

        log_msg = _("Checking for used SOTP...", log=True)[1]
        self.logger.debug(log_msg)
        if not self.one_iter_hash:
            raise Exception(_("You have to set self.one_iter_hash first."))

        # Check if we checked this hash before (in this auth request). This is
        # to lower our load.
        if self.one_iter_hash in self.checked_hashes:
            return

        # Add hash to processed hashes.
        self.checked_hashes.append(self.one_iter_hash)

        # This check is needed because we dont want to count recurring SOTP
        # requests as failed logins.
        if not self.allow_sotp_reuse:
            if self.user.is_used_sotp(hash=self.one_iter_hash):
                log_msg = _("Request contains an already used SOTP. Authentication will fail.", log=True)[1]
                self.logger.warning(log_msg)
                # If the password from this request is an already used SOTP
                # authentication must fail.
                self.auth_failed = True
                self.auth_message = "AUTH_ALREADY_USED_SOTP"

    def get_client(self):
        """ Try to get client of this request. """
        # If we got a host set client infos from it.
        if self.host and not self.client:
            self.client = self.host
            if not self.client:
                self.auth_failed = True
                self.auth_message = "AUTH_CLIENT_MISSING"
                return
            if self.host_ip:
                self.client_ip = self.host_ip
            # Search for host/node.
            if self.host_type:
                result = backend.search(attribute="name",
                                        value=self.host,
                                        object_type=self.host_type,
                                        return_type="instance")
            else:
                result = backend.search(attribute="name",
                                        value=self.host,
                                        object_types=['host', 'node'],
                                        return_type="instance")
                if result:
                    x_host = result[0]
                    if x_host.type != "node" and x_host.type != "host":
                        log_msg = _("Unknown host type {host_type}", log=True)[1]
                        log_msg = log_msg.format(host_type=self.host_type)
                        self.logger.warning(log_msg)
                        self.auth_failed = True
                        self.auth_message = "AUTH_UNKNOWN_HOST_TYPE"
                        return
            if not result:
                # No need to verify host (e.g. realm join).
                if not self.verify_host:
                    return
                log_msg = _("Unknown {host_type}: {host}", log=True)[1]
                log_msg = log_msg.format(host_type=self.host_type, host=self.host)
                self.logger.warning(log_msg)
                self.auth_failed = True
                self.auth_message = "AUTH_UNKNOWN_HOST"
                return
            # Get host.
            self.auth_host = result[0]
            # Nothing more to do for host requests.
            return

        # Try to get client by IP address.
        if not self.auth_client:
            if not self.client:
                if not self.client_ip:
                    self.auth_failed = True
                    self.auth_message = "AUTH_CLIENT_IP_MISSING"
                    return
                client_result = backend.search(object_type="client",
                                            attribute="address",
                                            value=self.client_ip,
                                            realm=config.realm,
                                            site=config.site,
                                            return_type="instance")
                if client_result:
                    self.auth_client = client_result[0]
                    self.client = self.auth_client.name

        if not self.client:
            self.auth_failed = True
            self.auth_message = "AUTH_CLIENT_MISSING"
            return

        # Create client instance for the client of this request.
        if not self.auth_client:
            self.auth_client = backend.get_object(object_type="client",
                                                realm=config.realm,
                                                site=config.site,
                                                name=self.client,
                                                run_policies=True,
                                                _no_func_cache=True)

        # If client is set it must exist for authentication to proceed.
        if not self.auth_client:
            # If client does not exist authentication is failed.
            self.auth_failed = True
            log_msg = _("Client '{client}' does not exist.", log=True)[1]
            log_msg = log_msg.format(client=self.client)
            self.logger.error(log_msg)
            self.auth_message = "AUTH_CLIENT_UNKNOWN"
            return

        # If client is not enabled authentication must fail.
        if not self.auth_client.enabled and not self.user.allow_disabled_login:
            log_msg = _("Client '{client}' is disabled.", log=True)[1]
            log_msg = log_msg.format(client=self.client)
            self.logger.debug(log_msg)
            # If client is disabled auth must fail.
            self.auth_failed = True
            self.auth_message = "AUTH_CLIENT_DISABLED"
            return

        # Get accessgroup from client.
        if not self.access_group:
            self.access_group = self.auth_client.access_group
            if not self.access_group:
                log_msg = _("Client does not have accessgroup set: {client_name}", log=True)[1]
                log_msg = log_msg.format(client_name=self.auth_client.name)
                self.logger.debug(log_msg)
                self.auth_failed = True
                self.auth_message = "AUTH_CLIENT_NO_ACCESSGROUP"
                return

    def check_accessgroup(self):
        """ Get accessgroup instance. """
        # If auth is already failed not need to check accessgroup.
        if self.auth_failed:
            return
        # Create accessgroup instance.
        if not self.auth_group:
            self.auth_group = backend.get_object(object_type="accessgroup",
                                                realm=config.realm,
                                                site=config.site,
                                                name=self.access_group,
                                                run_policies=True,
                                                _no_func_cache=True)
        # Check if group exists.
        if not self.auth_group:
            log_msg = _("Access group '{access_group}' does not exist.", log=True)[1]
            log_msg = log_msg.format(access_group=self.access_group)
            self.logger.warning(log_msg)
            # If group does not exist auth must fail.
            self.auth_failed = True
            self.auth_message = "AUTH_GROUP_UNKNOWN"
            return

        # If group is not enabled authentication must fail.
        if not self.auth_group.enabled and not self.user.allow_disabled_login:
            log_msg = _("Access group '{access_group}' is disabled.", log=True)[1]
            log_msg = log_msg.format(access_group=self.access_group)
            self.logger.warning(log_msg)
            # If group is disabled auth must fail.
            self.auth_failed = True
            self.auth_message = "AUTH_GROUP_DISABLED"
            return

        # Check if sessions are enabled for the accessgroup.
        if self.create_sessions:
            # FIXME: maybe we will add two options for accessgroups in the future.
            #        AccessGroup().session_verify_enabled and AccessGroup().session_creation_enabled
            #
            # If sessions are not enabled for the given access_group disable
            # session creation. Verification must still be done because we have
            # to check for sessions created from access_group parents.
            if not self.auth_group.sessions_enabled:
                self.create_sessions = False
                self.verify_sessions = False

    def check_user(self):
        """ Check user status. """
        global user_blocked_cache
        # If auth is already failed no need to check user status.
        if self.auth_failed:
            return
        # The site of the user, asked below and in authenticate().
        self.user_site = backend.get_object(object_type="site",
                                        uuid=self.user.site_uuid)
        # Check user admin status.
        self.user_is_admin = self.user.is_admin()

        # Make sure authentication with users realm is not disabled.
        if not self.user_is_admin \
        and not self.realm_logout \
        and not self.user.allow_disabled_login:
            user_realm = backend.get_object(object_type="realm",
                                        uuid=self.user.realm_uuid)
            if not user_realm.auth_enabled:
                log_msg = _("Authentication with realm is disabled: {realm_name}", log=True)[1]
                log_msg = log_msg.format(realm_name=user_realm.name)
                self.logger.warning(log_msg)
                self.auth_failed = True
                self.count_fails = False
                self.auth_message = "AUTH_REALM_DISABLED"
                return

            this_site = backend.get_object(object_type="site", uuid=config.site_uuid)
            if not this_site.auth_enabled:
                log_msg = _("Authentication with site is disabled: {site_realm}/{site_name}", log=True)[1]
                log_msg = log_msg.format(site_realm=this_site.realm, site_name=this_site.name)
                self.logger.warning(log_msg)
                self.auth_failed = True
                self.count_fails = False
                self.auth_message = "AUTH_SITE_DISABLED"
                return

            # The preauth of a login to a daemon asks this too, but a
            # verify request of authd (RADIUS, LDAP, the portal) comes
            # here without one.
            if not self.user_site.auth_enabled:
                log_msg = _("Authentication with site is disabled: {site_realm}/{site_name}", log=True)[1]
                log_msg = log_msg.format(site_realm=self.user_site.realm, site_name=self.user_site.name)
                self.logger.warning(log_msg)
                self.auth_failed = True
                self.count_fails = False
                self.auth_message = "AUTH_USER_SITE_DISABLED"
                return

            user_unit = backend.get_object(object_type="unit",
                                        uuid=self.user.unit_uuid)
            if not user_unit.enabled:
                log_msg = _("User unit disabled: {unit_path}", log=True)[1]
                log_msg = log_msg.format(unit_path=user_unit.rel_path)
                self.logger.warning(log_msg)
                self.auth_failed = True
                self.count_fails = False
                self.auth_message = "AUTH_UNIT_DISABLED"
                return


        # Make sure users unit is not disabled.
        if not self.user_is_admin \
        and not self.realm_logout \
        and not self.user.allow_disabled_login:
            users_unit = self.user.get_parent_object()
            if not users_unit.enabled:
                log_msg = _("Users unit is disabled: {unit_name}", log=True)[1]
                log_msg = log_msg.format(unit_name=users_unit.name)
                self.logger.warning(log_msg)
                self.auth_failed = True
                self.count_fails = False
                self.auth_message = "AUTH_UNIT_DISABLED"
                return

        # If user is disabled or locked authentication is failed.
        if not self.user.allow_disabled_login \
        and not self.user.enabled:
            log_msg = _("User '{user_name}' is disabled.", log=True)[1]
            log_msg = log_msg.format(user_name=self.user.name)
            self.logger.warning(log_msg)
            self.auth_message = "AUTH_USER_DISABLED"
            self.auth_failed = True
            self.count_fails = False
            return

        # Use user blocked cache. Only "blocked" is kept, never "not
        # blocked": a worker that remembered the user as not blocked
        # took the right password a few seconds after the block, and
        # the success then cleared the failed logins, so the block was
        # gone. Remembering a block keeps it at most 5 s longer. Per
        # user and access group: a block is for one access group.
        now = time.time()
        cache_key = (self.user.name, self.access_group)
        user_is_blocked = None
        try:
            blocked_data = user_blocked_cache[cache_key]
        except KeyError:
            pass
        else:
            cache_age = now - blocked_data['time']
            if cache_age <= 5 and blocked_data['blocked']:
                user_is_blocked = True
        if user_is_blocked is None:
            user_is_blocked = self.user.is_blocked(self.access_group,
                                                realm=config.realm,
                                                site=config.site)
            if user_is_blocked:
                user_blocked_cache[cache_key] = {
                                                'time'      : now,
                                                'blocked'   : True,
                                                }
            else:
                user_blocked_cache.pop(cache_key, None)

        if user_is_blocked:
            log_msg = _("User '{user_name}' is blocked for accessgroup '{access_group}'", log=True)[1]
            log_msg = log_msg.format(user_name=self.user.name, access_group=self.access_group)
            self.logger.warning(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_USER_BLOCKED"
            self.count_fails = False

    def get_user_tokens(self):
        """ Select user tokens based on request parameters. """
        # If auth is already failed no need to select user tokens.
        if self.auth_failed:
            return
        # If user is already authenticated (by session) no need to select user
        # tokens.
        if self.auth_status is True:
            return

        if self.user_token or self.src_token:
            # If a token was given load it.
            if self.src_token:
                token = self.src_token
            else:
                token = self.user_token
            if not token:
                msg = _("Token does not exist: {user_token}")
                msg = msg.format(user_token=token.rel_path)
                raise OTPmeException(msg)

            log_msg = _("Selecting token from request: {token_path}", log=True)[1]
            log_msg = log_msg.format(token_path=token.rel_path)
            self.logger.debug(log_msg)

            token_pass_type = token.pass_type
            if token_pass_type == "ssh_key":
                if self.auth_type == "ssh":
                    self.valid_user_tokens_ssh = [ token ]
            if token_pass_type == "smartcard":
                self.valid_user_tokens_smartcard = [ token ]
            if token_pass_type == "tiqr":
                self.valid_user_tokens_tiqr = [ token ]
            if token_pass_type == "static":
                self.valid_user_tokens_static = [ token ]
            if token_pass_type == "otp":
                self.valid_user_tokens_otp = [ token ]
            if token_pass_type == "script_static":
                self.valid_user_tokens_script_static = [ token ]
            if token_pass_type == "script_otp":
                self.valid_user_tokens_script_otp = [ token ]
            if token_pass_type == "otp_push":
                self.valid_user_tokens_otp_push = [ token ]
            if token_pass_type == "link":
                self.valid_user_tokens_link = [ token ]
            # A token that was given does not go through the selection
            # below, which says what counts: without this a wrong PIN
            # was never counted.
            if self.given_token_counts_fails(token):
                self.count_fails_tokens.append(token)

        else:
            log_msg = _("Selecting user tokens based on access_group '{access_group}'", log=True)[1]
            log_msg = log_msg.format(access_group=self.access_group)
            self.logger.debug(log_msg)

            # Make sure we honor self.require_pass_types when selecting tokens.
            select_tokens = ['otp', 'ssh_key', 'static', 'smartcard', 'tiqr', 'dot1x', 'link']
            if self.auth_mode == "static" or self.auth_mode == "auto":
                if self.require_pass_types \
                and "static" not in self.require_pass_types:
                    try:
                        select_tokens.remove('static')
                    except ValueError:
                        pass

            if self.auth_mode == "otp" or self.auth_mode == "auto":
                if self.require_pass_types \
                and "otp" not in self.require_pass_types:
                    try:
                        select_tokens.remove('otp')
                    except ValueError:
                        pass

            if self.auth_type == "ssh":
                if self.require_pass_types \
                and "ssh_key" not in self.require_pass_types:
                    try:
                        select_tokens.remove('ssh_key')
                    except ValueError:
                        pass
            else:
                try:
                    select_tokens.remove('ssh_key')
                except ValueError:
                    pass

            if self.auth_type == "smartcard":
                if self.require_pass_types \
                and "smartcard" not in self.require_pass_types:
                    try:
                        select_tokens.remove('smartcard')
                    except ValueError:
                        pass
            else:
                try:
                    select_tokens.remove('smartcard')
                except ValueError:
                    pass

            if self.auth_type == "tiqr":
                if self.require_pass_types \
                and "tiqr" not in self.require_pass_types:
                    try:
                        select_tokens.remove('tiqr')
                    except ValueError:
                        pass
            else:
                try:
                    select_tokens.remove('tiqr')
                except ValueError:
                    pass

            if self.auth_client and self.auth_client.dot1x_auth:
                try:
                    select_tokens.remove('otp')
                except ValueError:
                    pass
                try:
                    select_tokens.remove('ssh_key')
                except ValueError:
                    pass
                try:
                    select_tokens.remove('static')
                except ValueError:
                    pass
                try:
                    select_tokens.remove('smartcard')
                except ValueError:
                    pass
            else:
                try:
                    select_tokens.remove('dot1x')
                except ValueError:
                    pass

            # The script of a script token checks a password or an OTP. A
            # request without one (smartcard, tiqr, ssh) must not run it:
            # a script that e.g. does a LDAP bind may take no password
            # for an anonymous one.
            if self.auth_type in ("clear-text", "mschap") \
            and not (self.auth_client and self.auth_client.dot1x_auth):
                pass_types = ["script_static", "script_otp"]
                # The password and the OTP of an otp_push token come in
                # one string, which MSCHAP does not give us.
                if self.auth_type == "clear-text":
                    pass_types.append("otp_push")
                for pass_type in pass_types:
                    if self.require_pass_types \
                    and pass_type not in self.require_pass_types:
                        continue
                    select_tokens.append(pass_type)

            valid_ags = [self.auth_group]
            master_group = self.auth_group.get_master_group()
            if master_group:
                if master_group.name != config.sso_access_group:
                    valid_ags += self.auth_group.parents(recursive=True,
                                                        return_type="instance")
            # Get 802.1x tokens?
            dot1x_tokens = False
            if "dot1x" in select_tokens:
                dot1x_tokens = True

            for ag in valid_ags:
                # Select user tokens by pass type and self.allowed_token_types if given.
                ag_tokens = self.user.get_tokens(support_dot1x=dot1x_tokens,
                                                access_group=ag,
                                                host=self.auth_host,
                                                client=self.auth_client,
                                                return_type="instance",
                                                quiet=False)
                for token in ag_tokens:
                    if token.temp_password_hash:
                        self.temp_pass_tokens.append(token)
                    if not self.user_default_token:
                        if token.uuid == self.user.default_token:
                            self.user_default_token = token
                            continue
                    if dot1x_tokens:
                        if token.support_dot1x:
                            self.valid_user_tokens_dot1x.append(token)
                    if token.pass_type not in select_tokens:
                        continue
                    if token.count_fails:
                        self.count_fails_tokens.append(token)
                    elif token.pass_type == "tiqr" \
                    and getattr(self, "tiqr_pin", None):
                        # The PIN is what can be guessed, see
                        # self.tiqr_pin.
                        self.count_fails_tokens.append(token)
                    elif token.pass_type == "link" \
                    and self.link_counts_fails(token):
                        # What is guessed is the secret of the token
                        # the link points to.
                        self.count_fails_tokens.append(token)
                    if token.pass_type == "static":
                        self.valid_user_tokens_static.append(token)
                    if token.pass_type == "otp":
                        self.valid_user_tokens_otp.append(token)
                    if token.pass_type == "otp_push":
                        self.valid_user_tokens_otp_push.append(token)
                    # Lists of their own, verified after the tokens we
                    # can check without running a script.
                    if token.pass_type == "script_static":
                        self.valid_user_tokens_script_static.append(token)
                    if token.pass_type == "script_otp":
                        self.valid_user_tokens_script_otp.append(token)
                    if token.pass_type == "ssh_key":
                        self.valid_user_tokens_ssh.append(token)
                    if token.pass_type == "smartcard":
                        self.valid_user_tokens_smartcard.append(token)
                    if token.pass_type == "tiqr":
                        self.valid_user_tokens_tiqr.append(token)
                    if token.pass_type == "link":
                        self.valid_user_tokens_link.append(token)

        # If no token was found log it and set authentication failed.
        if not self.valid_user_tokens_static \
        and not self.valid_user_tokens_otp \
        and not self.valid_user_tokens_script_static \
        and not self.valid_user_tokens_script_otp \
        and not self.valid_user_tokens_otp_push \
        and not self.valid_user_tokens_smartcard \
        and not self.valid_user_tokens_tiqr \
        and not self.valid_user_tokens_link \
        and not self.valid_user_tokens_dot1x \
        and not self.valid_user_tokens_ssh \
        and not self.temp_pass_tokens \
        and not self.user_default_token:
            log_msg = _("Unable to find a token to verify this request.", log=True)[1]
            self.logger.warning(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_TOKEN_MISSING"
        # Without a token whose secret somebody could arrive at by
        # trying, we must not count failed logins and must not block
        # users. Otherwise anybody could lock out a user who has only a
        # security key or a phone, by sending passwords that no token of
        # theirs would ever have accepted.
        #
        # Which tokens those are is the token's own answer
        # (Token.count_fails), not something read off pass_type here:
        # that only ever recognised static passwords, leaving OTP tokens
        # -- the case RFC 4226 explicitly asks to throttle -- uncounted,
        # and disagreeing with the line above about script_static.
        if not self.count_fails_tokens:
            if not self.user_default_token:
                self.count_fails = False
            elif not self.user_default_token.count_fails:
                self.count_fails = False

    def try_temp_pass_auth(self, verify_token, token_verify_parms):
        """ Check temp password if set. """
        if verify_token.temp_password_hash is None:
            return None

        # Verify temp password.
        if self.auth_type == "mschap":
            try:
                verify_status = verify_token.verify_mschap_static(temp=True, **token_verify_parms)
            except Exception as e:
                log_msg = _("Verification of token (temp) '{token_name}' returned error: {error}", log=True)[1]
                log_msg = log_msg.format(token_name=token.name, error=e)
                self.logger.critical(log_msg)
                config.raise_exception()
        else:
            t_args = {}
            t_args['challenge'] = self.challenge
            t_args['response'] = self.response
            t_args['password'] = self.password
            try:
                verify_status = verify_token.verify_temp_password(**t_args)
            except Exception as e:
                log_msg = _("Verification of token (temp) '{token_name}' returned error: {error}", log=True)[1]
                log_msg = log_msg.format(token_name=token.name, error=e)
                self.logger.critical(log_msg)
                config.raise_exception()

        if verify_status is None:
            return None
        if verify_status is False:
            # FIXME: We should return False if token failed (e.g. found already used OTP)
            #return None
            return False
        # Mark auth as temp password auth.
        self.temp_password_auth = True
        # Make sure session is only valid as long as the temp password.
        self.session_timeout = int(verify_token.temp_password_expire - time.time())
        self.session_unused_timeout = self.session_timeout
        return verify_status

    def verify_user_token(self, token, temp=False):
        """ Verify the given user token. """
        if not token.enabled:
            log_msg = _("Not verifying disabled token: {token_name}", log=True)[1]
            log_msg = log_msg.format(token_name=token.name)
            self.logger.debug(log_msg)
            return None

        # Make sure we use the destination token for linked tokens.
        dst_token = None
        _verify_token = token
        if token.destination_token:
            # Once: the property asks the backend on every access.
            dst_token = token.dst_token
            if not dst_token:
                log_msg = _("Token '{token_name}' is missing its destination token.", log=True)[1]
                log_msg = log_msg.format(token_name=token.name)
                self.logger.error(log_msg)
                # This should normally not happen and is probably a
                # configuration error.
                self.auth_failed = True
                self.auth_message = "AUTH_CONFIG_ERROR"
                return None
            if not dst_token.enabled:
                log_msg = _("Not verifying disabled destination token: {token_path}", log=True)[1]
                log_msg = log_msg.format(token_path=dst_token.rel_path)
                self.logger.debug(log_msg)
                return None
            # The destination token is what everything below reads to
            # decide what kind of credential is being verified -- which
            # parameters the request needs, whether dot1x is possible,
            # what auth mode this ends up being. That is true no matter
            # which site holds it; only its secret cannot be checked
            # here. What belongs to us instead of to the credential
            # (VLAN, policies) reads self.auth_token, which stays the
            # link.
            _verify_token = dst_token

        # Check for a second factor token.
        if _verify_token.second_factor_token_enabled:
            try:
                _sftoken = _verify_token.get_sftoken()
            except Exception as e:
                log_msg = _("Unable to load second factor token of '{token_path}': {error}", log=True)[1]
                log_msg = log_msg.format(token_path=token.rel_path, error=e)
                self.logger.critical(log_msg)
                return None
        else:
            _sftoken = None

        # Set auth data depending on token type.
        token_verify_parms = {}
        token_verify_parms['auth_type'] = self.auth_type
        if _verify_token.pass_type == "otp":
            token_verify_parms['challenge'] = self.challenge
            token_verify_parms['response'] = self.response
            token_verify_parms['otp'] = self.password

        if _verify_token.pass_type == "static":
            token_verify_parms['challenge'] = self.challenge
            token_verify_parms['response'] = self.response
            token_verify_parms['password'] = self.password

        if _verify_token.pass_type == "ssh_key":
            if self.auth_type == "mschap":
                return None
            token_verify_parms['challenge'] = self.challenge
            token_verify_parms['response'] = self.response
            token_verify_parms['otp'] = self.password

        if _verify_token.token_type.startswith("script_"):
            # No password or OTP, nothing to check. get_user_tokens()
            # does not select it then, but the default token and the
            # destination of a link get here without its checks.
            if self.auth_type not in ("clear-text", "mschap"):
                return None
            token_verify_parms['auth_user'] = self.user.name
            token_verify_parms['auth_group'] = self.access_group
            token_verify_parms['auth_token'] = _verify_token.name
            token_verify_parms['auth_client'] = self.client
            token_verify_parms['auth_client_ip'] = self.client_ip
            if self.auth_type == "clear-text":
                if _verify_token.token_type == "script_otp":
                    token_verify_parms['auth_otp'] = self.password
                if _verify_token.token_type == "script_static":
                    token_verify_parms['auth_pass'] = self.password
            if self.auth_type == "mschap":
                token_verify_parms['auth_challenge'] = self.challenge
                token_verify_parms['auth_response'] = self.response

        # Not only in get_user_tokens(), which the default token does not
        # go through. A temp password of the token is a normal password.
        if _verify_token.pass_type == "otp_push" and not temp:
            if self.auth_type != "clear-text":
                return None
            if self.auth_client and self.auth_client.dot1x_auth:
                return None
            # Other types are refused after the verify, but this one
            # sends an OTP.
            if self.allowed_token_types \
            and _verify_token.token_type not in self.allowed_token_types:
                return None

        if self.auth_client and self.auth_client.dot1x_auth:
            if self.auth_type == "clear-text":
                token_verify_parms['password'] = self.password
            if self.auth_type == "mschap":
                token_verify_parms['challenge'] = self.challenge
                token_verify_parms['response'] = self.response

        # Handle dot1x auth.
        do_dot1x_auth = False
        if self.auth_client and self.auth_client.dot1x_auth:
            if _verify_token.support_dot1x:
                do_dot1x_auth = True

        # Handle smartcard tokens.
        if not temp and not do_dot1x_auth:
            found_smartcard_token = False
            if _verify_token.pass_type == "smartcard":
                found_smartcard_token = True
            if _sftoken and _sftoken.pass_type == "smartcard":
                found_smartcard_token = True
            if found_smartcard_token:
                if not self.smartcard_data:
                    return
                # Add smartcard data to token verify parameters.
                token_verify_parms['smartcard_data'] = self.smartcard_data

        # Handle tiqr tokens. Same shape as smartcard above, with a
        # channel of its own: no card is involved, the app answers a
        # challenge, and the dict is assembled here rather than sent by
        # a host.
        if not temp and not do_dot1x_auth:
            if _verify_token.pass_type == "tiqr":
                if not self.token_auth_data:
                    return
                # Add token auth data to token verify parameters.
                token_verify_parms['token_auth_data'] = self.token_auth_data

        # Add session UUID.
        token_verify_parms['session_uuid'] = self.new_session_uuid

        log_msg = _("Verifying {token_type}-token '{token_path}'.", log=True)[1]
        log_msg = log_msg.format(token_type=token.token_type, token_path=token.rel_path)
        self.logger.debug(log_msg)

        # A verify() that raises is logged and means "not this token".
        # Unset, it ended the login with an UnboundLocalError.
        verify_status = None

        # Only a destination token on another site has to be verified
        # there. One of our own is verified right here like any other
        # token -- <_verify_token> is it already.
        if dst_token and dst_token.site != config.site:
            jwt_challenge = stuff.gen_secret(32)
            jwt_access_group = f"{config.site}/{self.access_group}"
            verify_args = token_verify_parms.copy()
            verify_args['username'] = self.user.name
            verify_args['token_uuid'] = token.uuid
            verify_args['jwt_reason'] = "DST_TOKEN_VERIFY"
            verify_args['jwt_access_group'] = jwt_access_group
            verify_args['jwt_challenge'] = jwt_challenge
            verify_args['dot1x_auth'] = do_dot1x_auth
            verify_args['client'] = self.client
            verify_args['client_ip'] = self.client_ip
            verify_command = "token_verify"
            if self.auth_type == "clear-text":
                verify_args['password'] = self.password
            if self.auth_type == "mschap":
                verify_command = "token_verify_mschap"
                verify_args['challenge'] = self.challenge
                verify_args['response'] = self.response
            if dst_token.token_type == "fido2":
                verify_command = "token_verify_smartcard"
                verify_args['smartcard_data'] = self.smartcard_data
            if dst_token.pass_type == "smartcard":
                verify_command = "token_verify_smartcard"
                verify_args['smartcard_data'] = self.smartcard_data
            try:
                authd_conn = connections.get("authd",
                                            realm=config.realm,
                                            site=dst_token.site,
                                            auto_preauth=True,
                                            auto_auth=False)
            except Exception as e:
                log_msg = _("Link token redirect connection failed: {token}: {e}", log=True)[1]
                log_msg = log_msg.format(token=dst_token.rel_path, e=e)
                self.logger.warning(log_msg)
                return None
            try:
                verify_status, \
                status_code, \
                response, \
                binary_data = authd_conn.send(command=verify_command,
                                            command_args=verify_args)
            except Exception as e:
                log_msg = _("Link token redirect command failed: {token}: {command}", log=True)[1]
                log_msg = log_msg.format(token=dst_token.rel_path,
                                        command=verify_command)
                log_msg = f"{log_msg}: {e}"
                self.logger.warning(log_msg)
                return None
            finally:
                authd_conn.close()

            if verify_status is not True:
                # send() turns everything that is not OK into False, and
                # False means "this token failed for good" down below,
                # which ends the whole request. The other site cannot
                # tell us that much anyway: a token that simply did not
                # match answers with the same "Auth failed" as a denied
                # permission or a rejected accessgroup. So treat it the
                # way a local verify() treats a password that does not
                # match -- not this token, try the next one.
                log_msg = _("Link token not verified by its site: {token_path}: {status_code}", log=True)[1]
                log_msg = log_msg.format(token_path=dst_token.rel_path,
                                        status_code=status_code)
                self.logger.info(log_msg)
                return None

            if not self.verify_dst_token_jwt(response.get('jwt'),
                                            dst_token, jwt_challenge):
                return None

            if self.auth_type == "mschap":
                # Same shape the local verify() would have returned, so
                # that everything below reads it the same way: status,
                # NT_KEY, and the one time value the session hash is
                # built from. With get(): a site that still runs an
                # older version answers without these and would
                # otherwise take the request down with a KeyError.
                mschap_status = (verify_status,
                                response.get('nt_key'),
                                response.get('pass_hash'))
                if mschap_status[2] is None:
                    # A session stores that value as its hash and
                    # rebuilds the MSCHAP response from it on the next
                    # request. Without one it would match nothing and
                    # log a critical per request, so do not make one --
                    # every request goes to the destination site
                    # instead. A static token gets here: its hash
                    # answers any future challenge and therefore stays
                    # where it belongs.
                    log_msg = _("No session for '{token_path}': its site keeps the password hash.", log=True)[1]
                    log_msg = log_msg.format(token_path=dst_token.rel_path)
                    self.logger.info(log_msg)
                    self.create_sessions = False
        else:
            if temp:
                # Try to verify token. A status of None means continue to next token.
                verify_status = self.try_temp_pass_auth(_verify_token,
                                                    token_verify_parms)
            else:
                if do_dot1x_auth:
                    try:
                        verify_status = _verify_token.verify_dot1x(**token_verify_parms)
                    except Exception as e:
                        log_msg = _("Verification of token '{token_name}' returned error: {error}", log=True)[1]
                        log_msg = log_msg.format(token_name=token.name, error=e)
                        self.logger.critical(log_msg)
                        config.raise_exception()
                else:
                    try:
                        if _verify_token.pass_type == "otp_push" \
                        and _verify_token.site != config.site:
                            verify_status = self.verify_push_remote(_verify_token)
                        elif _verify_token.pass_type == "otp_push" \
                        and self.otp_push_id:
                            verify_status = _verify_token.verify_push_id(
                                            push_id=self.otp_push_id,
                                            otp=self.password,
                                            access_group=self.auth_group.uuid,
                                            session_uuid=self.new_session_uuid)
                        elif _verify_token.pass_type == "otp_push":
                            # True with password and OTP, "push" with
                            # the password alone.
                            verify_status = _verify_token.verify_push(
                                            password=self.password,
                                            access_group=self.auth_group.uuid,
                                            session_uuid=self.new_session_uuid)
                        else:
                            verify_status = _verify_token.verify(**token_verify_parms)
                    except OTPAlreadyUsed:
                        # Used by another request since is_used_otp()
                        # said it was not, see Token._add_used_otp(): a
                        # replay, as one that is_used_otp() found.
                        verify_status = False
                    except Exception as e:
                        log_msg = _("Verification of token '{token_name}' returned error: {error}", log=True)[1]
                        log_msg = log_msg.format(token_name=token.name, error=e)
                        self.logger.critical(log_msg)
                        config.raise_exception()

            if self.auth_type == "mschap":
                # For OTP tokens verify() returns a tuple with verify status,
                # clear-text OTP, and NT_KEY. For static password tokens the
                # password hash is returned instead of the OTP.
                mschap_status = verify_status
                # Get status from return value.
                if isinstance(mschap_status, tuple):
                    verify_status = mschap_status[0]
                else:
                    verify_status = mschap_status

        if verify_status is None:
            # If we got "None" as status token verification was not successful
            # but is also not failed and we can check next token.
            return None

        if verify_status is False:
            # FIXME: We should return False if token failed (e.g. found already used OTP)
            #return None
            return False

        # If status is not None we found token of this request.
        self.auth_token = token
        self.verify_token = _verify_token

        # Get VLAN we will return in rlm_python module. From the token
        # that was selected here, not from the one holding the secret:
        # for a link token the VLAN says which network this site grants
        # this access, and the link is what lives here and is assigned
        # to our accessgroup. Both are the same object for a token
        # without a link.
        if do_dot1x_auth:
            self.vlan = self.get_vlan(self.auth_token)

        # Verify auth token.
        if not self.auth_failed:
            self.verify_auth_token()
        if self.auth_failed:
            return

        # Make sure we have a password hash.
        if self.password and not self.realm_login and not self.realm_logout:
            if self.temp_password_auth:
                if self.verify_token.temp_password_hash:
                    self.password_hash = self.verify_token.temp_password_hash
                    self.pass_hash_params = self.verify_token.temp_password_hash_params
                    self.request_cacheable = True
            elif self.verify_token.password_hash:
                # The hash of an otp_push token is that of its password
                # without the OTP. A session with it would let in the
                # password alone.
                if not self.verify_token.second_factor_token_enabled \
                and self.verify_token.pass_type != "otp_push":
                    self.password_hash = self.verify_token.password_hash
                    self.pass_hash_params = self.verify_token.password_hash_params
            if not self.password_hash:
                self.gen_pass_hash()

        # The "authenticate" policies ran in verify_auth_token() above,
        # which every path into here goes through -- session, JWT and
        # this one. Running them a second time here would run them
        # twice per request.

        # otp_push tokens need special handling.
        if self.verify_token.pass_type == "otp_push" \
        and not self.temp_password_auth and verify_status is not True:
            log_msg = _("Push password of token '{token_name}' is correct. Sending OTP to user...", log=True)[1]
            log_msg = log_msg.format(token_name=token.name)
            self.logger.debug(log_msg)
            # Make sure auth will fail.
            verify_status = False
            # But we dont want this request to be counted as failed login.
            self.count_fails = False
            # Now send the OTP.
            try:
                if self.push_answer is None:
                    self.sent_push_id = self.verify_token.send_otp(self.auth_group.uuid)
                    otp_sent = True
                else:
                    # The site of the token sent it, or not.
                    self.sent_push_id = self.push_answer.get('push_id')
                    otp_sent = bool(self.sent_push_id)
                    if self.push_answer.get('otp_push_limit'):
                        self.count_fails = True
            except LimitReached as e:
                # Too many OTPs sent. From here on it is a failed login
                # like any other, else the password could be sent
                # without end.
                self.logger.warning(str(e))
                self.count_fails = True
                otp_sent = False
            except Exception as e:
                log_msg = _("Error sending OTP to user: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                otp_sent = False
            if otp_sent:
                self.auth_message = "AUTH_OTP_PUSH"
                # Authentication with otp_push tokens always fails but if
                # the OTP was sent successful loglevel INFO is sufficient.
                self.error_log_method = self.logger.info
            else:
                self.auth_message = "AUTH_OTP_PUSH_FAILED"

        if verify_status is False:
            # If status is "False" the OTP was already used or any other
            # definitively failure occurred.
            self.auth_status = False
            # And thus no more verification should be done.
            self.auth_failed = True
            # And we want this request to be counted as failed login, but only
            # if self.count_fails was not set before (e.g. by otp_push token)
            if self.count_fails is None:
                self.count_fails = True
            return False

        # If token was verified successful set session parameters. Set auth mode
        # based on token type if needed.
        if self.auth_mode == "auto":
            if self.verify_token.pass_type in [ 'otp', 'otp_push', 'script_otp' ]:
                self.auth_mode = "otp"
            if self.verify_token.pass_type in [ 'static', 'script_static' ]:
                self.auth_mode = "static"
            if self.verify_token.pass_type in [ 'smartcard' ]:
                self.auth_mode = "smartcard"
            if self.verify_token.pass_type in [ 'tiqr' ]:
                self.auth_mode = "tiqr"
            if self.verify_token.pass_type in [ 'ssh_key' ]:
                self.auth_mode = "ssh"

        if self.auth_type == "mschap":
            # Set auth data we got from token.verify().
            self.nt_key = mschap_status[1]
            # Get clear-text OTP.
            if self.verify_token.pass_type == "otp":
                self.password = mschap_status[2]
                self.gen_pass_hash()
            # For static password tokens mschap_status contains the password
            # hash instead of the used clear-text password.
            if self.verify_token.pass_type == "static":
                self.password_hash = mschap_status[2]
            # For dot1x auth tokens mschap_status contains the password
            # hash instead of the used clear-text password.
            if self.auth_client and self.auth_client.dot1x_auth:
                self.password_hash = mschap_status[2]

        # A user from another site brings their auth scripts with them:
        # script objects of that site, written by its administrators and
        # run here, on our node, as one of our users. Our site says with
        # run_foreign_user_auth_scripts whether it wants that. It does not
        # by default, and then both scripts below are skipped.
        run_auth_scripts = True
        if self.user.site != config.site:
            run_auth_scripts = None
            my_site = backend.get_object(object_type="site",
                                        uuid=config.site_uuid)
            if my_site:
                try:
                    run_auth_scripts = my_site.get_config_parameter("run_foreign_user_auth_scripts")
                except Exception:
                    run_auth_scripts = None
            if run_auth_scripts is None:
                para_data = config.get_config_parameter("run_foreign_user_auth_scripts")
                run_auth_scripts = para_data['default']
            if not run_auth_scripts:
                if self.user.auth_script_enabled \
                or self.verify_token.auth_script_enabled:
                    log_msg = _("Not running the auth script of a user from another site: {user_name} ({user_site})", log=True)[1]
                    log_msg = log_msg.format(user_name=self.user.name, user_site=self.user.site)
                    self.logger.info(log_msg)

        # Check if the user has an auth script enabled.
        if self.user.auth_script_enabled and run_auth_scripts:
            # Set auth type idependent values.
            user_script_parms = {
                    'options'           : self.user.auth_script_options,
                    'auth_type'         : self.auth_type,
                    'auth_user'         : self.user.name,
                    'auth_group'        : self.access_group,
                    'auth_token'        : self.verify_token.name,
                    'auth_client'       : self.client,
                    'auth_client_ip'    : self.client_ip,
                    }

            if self.auth_mode == "otp":
                user_script_parms['auth_otp'] = self.password

            if self.auth_mode == "static":
                user_script_parms['auth_pass'] = self.password

            if self.auth_type == "mschap":
                user_script_parms['auth_challenge'] = self.challenge
                user_script_parms['auth_response'] = self.response
                user_script_parms['auth_nt_key'] = self.nt_key

            if self.auth_type == "ssh":
                user_script_parms['auth_challenge'] = self.challenge
                user_script_parms['auth_response'] = self.response
                user_script_parms['auth_otp'] = self.password

            auth_script_oid = backend.get_oid(object_type="script", uuid=self.user.auth_script)
            log_msg = _("Starting user authorization script: {auth_script_oid}", log=True)[1]
            log_msg = log_msg.format(auth_script_oid=auth_script_oid)
            self.logger.debug(log_msg)

            # Get groups the user is in.
            user_groups = self.user.get_groups(return_type="name")

            # Run auth script.
            try:
                auth_script_result = run_script(script_type="auth_script",
                                            script_uuid=self.user.auth_script,
                                            script_parms=user_script_parms,
                                            user=self.user.name,
                                            group=self.user.group,
                                            groups=user_groups)
            except Exception as e:
                log_msg = _("Error running user authorization script: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                self.auth_message = "USER_AUTH_SCRIPT_ERROR"
                self.auth_failed = True
                #config.raise_exception()
                return False

            # Check auth script return code.
            if not auth_script_result:
                log_msg = _("User '{user_name}' authenticated successful with token '{token_name}' but user authorization script returned failure.", log=True)[1]
                log_msg = log_msg.format(user_name=self.user.name, token_name=self.verify_token.name)
                self.logger.debug(log_msg)
                self.auth_message = "USER_AUTH_SCRIPT_FAILED"
                self.auth_failed = True
                # FIXME: Do we want to allow the auth script to decide
                #        if we should count failed login requests!!?
                # Return False as we found a valid token but user auth script
                # failed.
                return False

        # Check if the token has an auth script enabled.
        if self.verify_token.auth_script_enabled and run_auth_scripts:
            # Set auth type idependent values.
            token_script_parms = {
                    'options'           : self.verify_token.auth_script_options,
                    'auth_type'         : self.auth_type,
                    'auth_user'         : self.user.name,
                    'auth_group'        : self.access_group,
                    'auth_token'        : self.verify_token.name,
                    'auth_client'       : self.client,
                    'auth_client_ip'    : self.client_ip,
                    }

            if self.auth_mode == "otp":
                token_script_parms['auth_otp'] = self.password

            if self.auth_mode == "static":
                token_script_parms['auth_pass'] = self.password

            if self.auth_type == "mschap":
                token_script_parms['auth_challenge'] = self.challenge
                token_script_parms['auth_response'] = self.response
                token_script_parms['auth_nt_key'] = self.nt_key

            if self.auth_type == "ssh":
                token_script_parms['auth_challenge'] = self.challenge
                token_script_parms['auth_response'] = self.response
                token_script_parms['auth_otp'] = self.password

            log_msg = _("Starting token authorization script...", log=True)[1]
            self.logger.debug(log_msg)
            # Run auth script.
            try:
                auth_script_result = run_script(script_type="auth_script",
                                            script_uuid=self.verify_token.auth_script,
                                            script_parms=token_script_parms,
                                            user=self.user.name,
                                            group=self.user.group)
            except Exception as e:
                config.raise_exception()
                log_msg = _("Error running token authorization script: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.critical(log_msg)
                self.auth_message = "TOKEN_AUTH_SCRIPT_ERROR"
                self.auth_failed = True
                return False

            # Check auth script return code.
            if not auth_script_result:
                log_msg = _("Token '{token_name}' verified successful but token authorization script returned failure.", log=True)[1]
                log_msg = log_msg.format(token_name=self.verify_token.name)
                self.logger.debug(log_msg)
                self.auth_message = "TOKEN_AUTH_SCRIPT_FAILED"
                self.auth_failed = True
                # Return False as we found a valid token but auth script failed.
                return False

        # At this point token verification was successful!
        # Set auth status.
        self.auth_status = True
        # Set global auth type.
        config.auth_type = "token"

        # Handle non-realm login requests.
        log_msg = _("Token '{token_name}' verified successful.", log=True)[1]
        log_msg = log_msg.format(token_name=self.auth_token.name)
        self.logger.debug(log_msg)
        if self.auth_mode == "otp":
            if self.verify_token.pass_type == "script_otp":
                if self.realm_login:
                    self.auth_message = "LOGIN_OK_SCRIPT_OTP"
                else:
                    self.auth_message = "AUTH_OK_SCRIPT_OTP"
            if self.verify_token.pass_type in ("otp", "otp_push"):
                if self.realm_login:
                    self.auth_message = "LOGIN_OK_OTP"
                else:
                    self.auth_message = "AUTH_OK_OTP"
        if self.auth_mode == "static":
            if self.verify_token.pass_type == "script_static":
                if self.realm_login:
                    self.auth_message = "LOGIN_OK_SCRIPT_STATIC"
                else:
                    self.auth_message = "AUTH_OK_SCRIPT_STATIC"
            if self.verify_token.pass_type == "static":
                if self.realm_login:
                    self.auth_message = "LOGIN_OK_STATIC"
                else:
                    self.auth_message = "AUTH_OK_STATIC"
        if self.verify_token.pass_type == "ssh_key":
            if self.auth_type == "ssh":
                if self.password:
                    if self.realm_login:
                        self.auth_message = "LOGIN_OK_SSH_OTP"
                    else:
                        self.auth_message = "AUTH_OK_SSH_OTP"
                else:
                    if self.realm_login:
                        self.auth_message = "LOGIN_OK_SSH"
                    else:
                        self.auth_message = "AUTH_OK_SSH"
            else:
                if self.realm_login:
                    self.auth_message = "LOGIN_OK_STATIC"
                else:
                    self.auth_message = "AUTH_OK_STATIC"

        if self.auth_mode == "smartcard":
            if self.realm_login:
                self.auth_message = "LOGIN_OK_SMARTCARD"
            else:
                self.auth_message = "AUTH_OK_SMARTCARD"

        if self.auth_mode == "tiqr":
            if self.realm_login:
                self.auth_message = "LOGIN_OK_TIQR"
            else:
                self.auth_message = "AUTH_OK_TIQR"

        if self.auth_mode == "static":
            self.request_cacheable = True

        # Return True because we found a valid token.
        return True

    def verify_user_tokens(self, tokens):
        """ Check if one of the given tokens can authenticate this request. """
        for token in tokens:
            token_status = self.verify_user_token(token=token)
            # True means token verification successful.
            if token_status is True:
                return True
            # False means token verification failed.
            if token_status is False:
                self.auth_failed = True
                return False
            # A token may fail the request without saying so through its
            # status: a policy that denies it, a missing destination
            # token. Trying the next one then hands the request a second
            # chance it must not get.
            if self.auth_failed:
                return False
        # Default should be None (e.g. no valid token found)
        return None

    def verify_push_remote(self, token):
        """ Verify an otp_push token of another site, whose secrets we
        have (site trust). Done there all the same: the script that sends
        the OTP and its access data are not here.

        As OtppushToken.verify_push(): True, "push" or None. """
        jwt_challenge = stuff.gen_secret(32)
        verify_args = {
                    'username'          : self.user.name,
                    'token_uuid'        : token.uuid,
                    'password'          : self.password,
                    'host'              : config.host_data['name'],
                    'jwt_reason'        : "DST_TOKEN_VERIFY",
                    'jwt_access_group'  : f"{config.site}/{self.access_group}",
                    'jwt_challenge'     : jwt_challenge,
                    }
        try:
            authd_conn = connections.get("authd",
                                        realm=config.realm,
                                        site=token.site,
                                        auto_preauth=True,
                                        auto_auth=False)
        except Exception as e:
            log_msg = _("Failed to connect to the site of the push token: {token}: {e}", log=True)[1]
            log_msg = log_msg.format(token=token.rel_path, e=e)
            self.logger.warning(log_msg)
            return None
        try:
            status, \
            status_code, \
            response, \
            binary_data = authd_conn.send(command="token_verify",
                                        command_args=verify_args)
        except Exception as e:
            log_msg = _("Failed to verify push token on its site: {token}: {e}", log=True)[1]
            log_msg = log_msg.format(token=token.rel_path, e=e)
            self.logger.warning(log_msg)
            return None
        finally:
            authd_conn.close()
        if not isinstance(response, dict):
            return None
        if status is True:
            if self.verify_dst_token_jwt(response.get('jwt'), token,
                                        jwt_challenge):
                return True
            return None
        if response.get('otp_push') or response.get('otp_push_limit'):
            self.push_answer = response
            return "push"
        return None

    def verify_dst_token_jwt(self, dst_jwt, dst_token, jwt_challenge):
        """ Verify the JWT the destination site signed for us.

        The site key it is signed with says the answer came from that
        site and not from something in between, and the challenge we
        put in says it belongs to this request rather than to one
        recorded earlier. Only checking it makes either worth sending.
        """
        if not dst_jwt:
            log_msg = _("Link token verify response has no JWT: {token_path}", log=True)[1]
            log_msg = log_msg.format(token_path=dst_token.rel_path)
            self.logger.warning(log_msg)
            return False

        dst_site = backend.get_object(object_type="site",
                                    uuid=dst_token.site_uuid)
        if not dst_site:
            log_msg = _("Unknown site of destination token: {token_path}", log=True)[1]
            log_msg = log_msg.format(token_path=dst_token.rel_path)
            self.logger.warning(log_msg)
            return False

        try:
            jwt_data = jwt.decode(jwt=dst_jwt,
                                key=dst_site._cert_public_key,
                                algorithm='RS256')
        except Exception as e:
            log_msg = _("JWT of destination token site failed verification: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            return False

        # What we asked for has to be what came back.
        checks = [
                ('challenge', jwt_challenge),
                ('reason', "DST_TOKEN_VERIFY"),
                ('login_token', dst_token.uuid),
                ]
        for x_field, x_wanted in checks:
            x_got = jwt_data.get(x_field)
            if x_got == x_wanted:
                continue
            log_msg = _("JWT of destination token site has wrong {field}: {token_path}", log=True)[1]
            log_msg = log_msg.format(field=x_field, token_path=dst_token.rel_path)
            self.logger.warning(log_msg)
            return False

        return True

    def verify_jwt(self):
        """ Verify received JWT. """
        # The outer JWT is signed by the site that authenticated the user:
        # the users site or a site the users site trusts. A trusted site
        # gets the users tokens and may authenticate him itself, so its
        # JWT is as good as one of the users site.
        try:
            outer_jwt_data = jwt.decode(jwt=self.redirect_response,
                                        algorithm='RS256',
                                        options={'verify_signature': False})
            issuer_realm = outer_jwt_data['realm']
            issuer_site_name = outer_jwt_data['site']
        except Exception as e:
            log_msg = _("JWT verification failed: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_INVALID_OUTER_JWT"
            return

        if issuer_realm == self.user_site.realm \
        and issuer_site_name == self.user_site.name:
            issuer_site = self.user_site
        else:
            result = backend.search(object_type="site",
                                    attribute="name",
                                    value=issuer_site_name,
                                    realm=issuer_realm,
                                    return_type="instance")
            if not result:
                log_msg = _("JWT data with unknown site: {realm}/{site}", log=True)[1]
                log_msg = log_msg.format(realm=issuer_realm, site=issuer_site_name)
                self.logger.warning(log_msg)
                self.auth_failed = True
                self.auth_message = "AUTH_OUTER_JWT_UNKNOWN_SITE"
                self.count_fails = False
                return
            issuer_site = result[0]
            if issuer_site.uuid not in self.user_site.trusted_sites:
                log_msg = _("JWT signed by site not trusted by users site: {realm}/{site}", log=True)[1]
                log_msg = log_msg.format(realm=issuer_realm, site=issuer_site_name)
                self.logger.warning(log_msg)
                self.auth_failed = True
                self.auth_message = "AUTH_OUTER_JWT_UNTRUSTED_SITE"
                return

        # A user of our site logs in to us, he needs no JWT of ours.
        if self.user.site_uuid == config.site_uuid \
        and issuer_site.uuid == config.site_uuid:
            log_msg = _("JWT auth for user from own site: {user}", log=True)[1]
            log_msg = log_msg.format(user=self.user.name)
            self.logger.warning(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_JWT_FROM_OWN_SITE"
            return

        # The JWT reason we need to check.
        if self.jwt_reason:
            required_reason = self.jwt_reason
        else:
            required_reason = "REALM_AUTH"
            if self.realm_login:
                required_reason = "REALM_LOGIN"

        # Verify outer JWT with the key of the site that signed it.
        try:
            outer_jwt_data = jwt.decode(jwt=self.redirect_response,
                                key=issuer_site._cert_public_key,
                                algorithm='RS256')
        except Exception as e:
            log_msg = _("JWT verification failed: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_INVALID_OUTER_JWT"
            return

        # Get JWT challenge.
        try:
            jwt_string = outer_jwt_data['challenge']
        except Exception:
            log_msg = _("JWT data is missing challenge.", log=True)[1]
            self.logger.warning(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_JWT_CHALLENGE_MISSING"
            self.count_fails = False
            return

        # Make sure we got the correct JWT. The JWT includes a challenge,
        # so if the JWT string does not match the redirect challenge we got
        # from OTPmeServer() authentication must fail.
        if jwt_string != self.redirect_challenge:
            log_msg = _("Received wrong redirect challenge.", log=True)[1]
            self.logger.warning(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_WRONG_JWT_CHALLENGE"
            return

        # Get login token.
        try:
            login_token_uuid = outer_jwt_data['login_token']
        except Exception:
            login_token_uuid = None
            log_msg = _("JWT data is missing login token.", log=True)[1]
            self.logger.warning(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_JWT_TOKEN_MISSING"
            self.count_fails = False
            return

        # Check if user authenticated via socket on remote site.
        # This is used to disable authonaction policy for this request.
        try:
            config.socket_auth = outer_jwt_data['socket_auth']
        except KeyError:
            pass

        # Get auth accessgroup.
        if self.verify_jwt_ag:
            try:
                auth_accessgroup = outer_jwt_data['accessgroup']
            except Exception:
                auth_accessgroup = None
                log_msg = _("JWT data is missing login accessgroup.", log=True)[1]
                self.logger.warning(log_msg)
                self.auth_failed = True
                self.auth_message = "AUTH_JWT_ACCESSGROUP_MISSING"
                self.count_fails = False
                return

            # Verify outer JWT auth accessgroup.
            try:
                auth_ag_site = auth_accessgroup.split("/")[0]
                auth_ag_name = auth_accessgroup.split("/")[1]
            except IndexError:
                log_msg = _("Invalid accessgroup: {access_group}", log=True)[1]
                log_msg = log_msg.format(access_group=auth_accessgroup)
                self.logger.warning(log_msg)
                self.auth_failed = True
                self.auth_message = "AUTH_JWT_ACCESSGROUP_INVALID"
                self.count_fails = False
                return

            auth_ag_missmatch = False
            if auth_ag_site != self.user.site:
                if auth_ag_site != config.site:
                    auth_ag_missmatch = True
            if auth_ag_name != self.access_group:
                auth_ag_missmatch = True
            if auth_ag_missmatch:
                access_group = f"{config.site}/{self.access_group}"
                log_msg = _("Outer JWT accessgroup mismatch: {access_group} <> {auth_accessgroup}", log=True)[1]
                log_msg = log_msg.format(access_group=access_group, auth_accessgroup=auth_accessgroup)
                self.logger.warning(log_msg)
                self.auth_failed = True
                self.auth_message = "AUTH_JWT_ACCESSGROUP_MISMATCH"
                self.count_fails = False
                return

        # Get auth reason.
        try:
            auth_reason = outer_jwt_data['reason']
        except Exception:
            auth_reason = None
            log_msg = _("JWT data is missing auth reason.", log=True)[1]
            self.logger.warning(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_JWT_ACCESSGROUP_MISSING"
            self.count_fails = False
            return

        # Verify outer JWT auth reason.
        if auth_reason != required_reason:
            log_msg = _("Outer JWT reason mismatch: {required_reason} <> {auth_reason}", log=True)[1]
            log_msg = log_msg.format(required_reason=required_reason, auth_reason=auth_reason)
            self.logger.warning(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_JWT_REASON_MISMATCH"
            self.count_fails = False
            return

        # Decode inner JWT. This is the JWT we sent to the client in the
        # preauth_check phase. It must be signed by our site cert and
        # include our site/realm in its payload.
        try:
            inner_jwt_data = jwt.decode(jwt=jwt_string,
                                key=self.site_key,
                                algorithm='RS256')
        except Exception as e:
            log_msg = _("Unable to decode inner JWT: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_INVALID_INNER_JWT"
            return

        # Get inner JWT data.
        jwt_reason = inner_jwt_data['reason']
        jwt_realm = inner_jwt_data['realm']
        jwt_site = inner_jwt_data['site']
        jwt_user = inner_jwt_data['user']

        if jwt_realm != config.realm:
            log_msg = _("Inner JWT realm mismatch: {realm} <> {jwt_site}", log=True)[1]
            log_msg = log_msg.format(realm=config.realm, jwt_site=jwt_site)
            self.logger.warning(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_JWT_REALM_MISMATCH"
            return

        if jwt_site != config.site:
            log_msg = _("Inner JWT site mismatch: {site} <> {jwt_site}", log=True)[1]
            log_msg = log_msg.format(site=config.site, jwt_site=jwt_site)
            self.logger.warning(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_JWT_SITE_MISMATCH"
            return

        if jwt_user != self.user.name:
            log_msg = _("Inner JWT user mismatch: {user_name} <> {jwt_user}", log=True)[1]
            log_msg = log_msg.format(user_name=self.user.name, jwt_user=jwt_user)
            self.logger.warning(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_JWT_USER_MISMATCH"
            return

        if jwt_reason != required_reason:
            log_msg = _("Inner JWT reason mismatch: {required_reason} <> {jwt_reason}", log=True)[1]
            log_msg = log_msg.format(required_reason=required_reason, jwt_reason=jwt_reason)
            self.logger.warning(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_JWT_ACCESSGROUP_MISMATCH"
            return

        # Get user token used to request JWT from his site.
        self.auth_token = backend.get_object(object_type="token",
                                            uuid=login_token_uuid,
                                            run_policies=True,
                                            _no_func_cache=True)
        if not self.auth_token:
            self.auth_failed = True
            self.auth_message = "AUTH_JWT_UNKNOWN_TOKEN"
            return

        if self.auth_token.realm != self.user_site.realm:
            self.auth_failed = True
            self.auth_message = "AUTH_JWT_INVALID_TOKEN_REALM"
            return

        if self.auth_token.site != self.user_site.name:
            self.auth_failed = True
            self.auth_message = "AUTH_JWT_INVALID_TOKEN_SITE"
            return

        # Verify auth token (group membership etc.)
        self.verify_auth_token()

        if self.auth_failed:
            return

        # Get vlan on dot1x auth.
        if self.auth_client and self.auth_client.dot1x_auth:
            if self.auth_token.support_dot1x:
                self.vlan = self.get_vlan(self.auth_token)

        self.auth_status = True
        if self.realm_login:
            self.auth_message = "LOGIN_OK_JWT"
        else:
            self.auth_message = "AUTH_OK_JWT"
        # For JWT auth we use the redirect response as password
        # because we need a password hash for the session/SLP.
        self.password = self.redirect_response

    def check_max_sessions(self):
        """ Check for max_sessions. """
        # Fetch all matching sessions together with their last_used timestamp
        # in a single SQL query. Filtering by token at the backend avoids
        # returning sessions that belong to other tokens. Outdating expired
        # sessions is handled asynchronously by authd, so we only need the
        # UUIDs and last_used timestamps here.
        # Request 'uuid' together with 'last_used' so the backend returns
        # a {uuid: {attr: value}} dict; passing 'last_used' alone would
        # trigger the single-attribute shortcut and return a flat list.
        session_data = backend.get_sessions(user=self.user.uuid,
                                access_group=self.auth_group.uuid,
                                token=self.auth_token.uuid,
                                return_attributes=['uuid', 'last_used'])
        # Fast path: below the limit, nothing to do.
        if (len(session_data) + 1) <= self.auth_group.max_sessions:
            return

        log_msg = _("Max sessions reached for this accessgroup: {max_sessions}", log=True)[1]
        log_msg = log_msg.format(max_sessions=self.auth_group.max_sessions)
        self.logger.debug(log_msg)

        log_msg = _("Checking for sessions older than relogin timeout: {relogin_timeout}", log=True)[1]
        log_msg = log_msg.format(relogin_timeout=self.auth_group.relogin_timeout)
        self.logger.debug(log_msg)

        # Sort sessions by last_used ascending (oldest first); UUID is used as
        # a deterministic tie-breaker.
        sorted_sessions = sorted(
            session_data.items(),
            key=lambda item: (item[1].get('last_used') or 0, item[0]),
        )

        now = time.time()
        deleted_count = 0
        need_to_free = len(session_data) + 1 - self.auth_group.max_sessions
        for session_uuid, attrs in sorted_sessions:
            if deleted_count >= need_to_free:
                break
            # Load the session and verify its backing file is still present.
            # Bypass the object cache so a previously cached instance doesn't
            # mask a missing config file.
            session_x = backend.get_object(object_type="session",
                                            uuid=session_uuid,
                                            use_cache=False)
            if session_x and not backend.object_exists(session_x.oid):
                session_x = None
            if not session_x:
                # Stale index entry: index row present but config file gone.
                # Clean up the orphan so we don't keep tripping over it, and
                # count the slot as freed.
                try:
                    session_oid = backend.get_oid(session_uuid, instance=True)
                    if session_oid:
                        backend.delete_object(session_oid)
                except Exception as e:
                    log_msg = _("Failed to clean up stale session index entry {session_uuid}: {error}", log=True)[1]
                    log_msg = log_msg.format(session_uuid=session_uuid, error=e)
                    self.logger.warning(log_msg)
                deleted_count += 1
                continue
            # Derive session age: prefer last_used from the index, fall back
            # to creation_time for sessions that have never been updated.
            ref_time = attrs.get('last_used') or session_x.creation_time
            session_age = (now - ref_time) if ref_time else float('inf')
            # Sessions are sorted oldest-first; once we hit one that's still
            # within the relogin timeout, all remaining ones are younger.
            if self.auth_group.relogin_timeout > 0:
                if session_age < self.auth_group.relogin_timeout:
                    break
            log_msg = _("Deleting session '{session_name}' based on max_sessions/relogin_timeout configured for this group.", log=True)[1]
            log_msg = log_msg.format(session_name=session_x.name)
            self.logger.debug(log_msg)
            # Whether the slot is free is whether the session is gone,
            # not what delete() says: it gives back False when it failed
            # (the default callback does not raise), and also when only
            # a child session of it was left, in another accessgroup.
            try:
                session_x.delete(force=True, recursive=True,
                                verify_acls=False)
            except Exception as e:
                config.raise_exception()
                log_msg = _("Error removing session '{session_name}': {error}", log=True)[1]
                log_msg = log_msg.format(session_name=session_x.name, error=e)
                self.logger.warning(log_msg)
            if backend.object_exists(session_x.oid):
                log_msg = _("Error removing session '{session_name}': {error}", log=True)[1]
                log_msg = log_msg.format(session_name=session_x.name,
                                        error="still there")
                self.logger.warning(log_msg)
                # The next oldest one, if it may go.
                continue
            deleted_count += 1

        if (len(session_data) - deleted_count + 1) > self.auth_group.max_sessions:
            log_msg = _("Max sessions reached for this accessgroup and no outdated session found.", log=True)[1]
            self.logger.debug(log_msg)
            self.auth_failed = True
            self.auth_message = "AUTH_FAILED_MAX_SESSIONS"
            self.count_fails = False

    def _compute_oidc_granted_scope(self, token, client, requested_scope_str):
        """ Compute the granted OIDC scope as the intersection of:
            - requested scopes (from /authorize)
            - scopes the auth token can hand out
              (token.get_scopes(include_roles=True, skip_disabled=True))
            - scopes the OIDC client allows
              (client.get_scopes(include_roles=False, skip_disabled=True))

        A scope is granted only if it appears in ALL three. Order is
        preserved from the request so RPs see a stable ordering.
        Returns a space-separated string suitable for OIDCSession.scope.
        """
        requested = (requested_scope_str or "").split()
        if not requested:
            return ""
        try:
            token_ids = set(token.get_scopes(return_type="scope_id",
                                              include_roles=True,
                                              skip_disabled=True) or [])
        except Exception:
            token_ids = set()
        try:
            client_ids = set(client.get_scopes(return_type="scope_id",
                                                include_roles=False,
                                                skip_disabled=True) or [])
        except Exception:
            client_ids = set()
        allowed = token_ids & client_ids
        granted = [s for s in requested if s in allowed]
        return " ".join(granted)

    def create_user_sessions(self):
        """ Create sessions. """
        # If session creation is disabled we are done.
        # OIDC /authorize is the exception: the OIDCSession is a logical
        # child of the existing SSO parent session, not a new top-level
        # session, so the RP access_group's ``sessions_enabled`` flag
        # must not gate it.
        if not self.create_sessions and not self.oidc_context:
            return

        # Cannot create sessions for script OTP token when doing MSCHAP auth.
        if self.verify_token.pass_type == "script_otp":
            if self.auth_type == "mschap":
                log_msg = _("Cannot create sessions for MSCHAP request with token/password type: {pass_type}", log=True)[1]
                log_msg = log_msg.format(pass_type=self.verify_token.pass_type)
                self.logger.warning(log_msg)
                return

        if not self.auth_failed:
            # Create parent session instance.
            client_uuid = None
            if self.auth_client:
                client_uuid = self.auth_client.uuid
            if self.auth_host:
                client_uuid = self.auth_host.uuid
            if self.oidc_context:
                # OIDC /authorize: the user authenticated via SOTP
                # (or fresh creds), and SOTP-verify already located
                # the parent SSO session as ``self.auth_session``.
                # We do NOT create a new top-level session here --
                # we just hang an OIDCSession off the existing
                # parent. ``session`` (constructed above) is dropped.
                if not self.auth_session:
                    log_msg = _("OIDC /authorize without parent SSO session for user '{user}' -- nothing to attach to.",
                                log=True)[1]
                    log_msg = log_msg.format(user=self.user.name)
                    self.logger.warning(log_msg)
                    self._oidc_authcode = None
                    self.auth_failed = True
                else:
                    granted_scope = self._compute_oidc_granted_scope(
                                                self.auth_token,
                                                self.auth_client,
                                                self.oidc_scope)
                    try:
                        oidc_session, authcode = self.auth_session.add_oidc_child_session(
                                    client_uuid=self.auth_client.uuid,
                                    scope=granted_scope,
                                    nonce=self.oidc_nonce,
                                    redirect_uri=self.oidc_redirect_uri,
                                    code_challenge=self.oidc_code_challenge,
                                    code_challenge_method=self.oidc_code_challenge_method)
                        self._oidc_authcode = authcode
                        self.log_session_id = f"new:{oidc_session.session_id}"
                        log_msg = _("OIDC session '{sid}' created for user '{user}' (scope='{scope}').", log=True)[1]
                        log_msg = log_msg.format(sid=oidc_session.session_id,
                                                user=self.user.name,
                                                scope=granted_scope)
                        self.logger.info(log_msg)
                    except Exception as e:
                        log_msg = _("Failed to create OIDCSession: {err}", log=True)[1]
                        log_msg = log_msg.format(err=e)
                        self.logger.warning(log_msg)
                        self._oidc_authcode = None
                        self.auth_failed = True
                        return
                    # Set session created for this request.
                    self.auth_session = oidc_session
            else:
                # For SSO accessgroup we have to create a random password
                # to prevent login with the same OTP.
                if self.access_group == config.sso_access_group:
                    self.password = stuff.gen_password(32)
                    self.gen_pass_hash()
                elif not self.password_hash:
                    self.gen_pass_hash()
                if self.verify_token.pass_type == "static":
                    session_logout_pass = slp.gen(self.new_session_uuid)
                else:
                    session_logout_pass = slp.gen(self.one_iter_hash)
                # Create session.
                session = Session(self.auth_type, self.user.name,
                                pass_hash=self.password_hash,
                                pass_hash_params=self.pass_hash_params,
                                temp_pass=self.temp_password_auth,
                                slp=session_logout_pass,
                                token=self.auth_token.uuid,
                                uuid=self.new_session_uuid,
                                access_group=self.access_group,
                                client=client_uuid,
                                client_ip=self.client_ip,
                                authorize_host=self.authorize_host)
                # The PIN of a tiqr token was checked with the response
                # (TiqrToken.verify()): two factors the node saw.
                extra_amr = list(self.extra_amr)
                if self.tiqr_pin and self.verify_token.pass_type == "tiqr":
                    for x in ("pin", "mfa"):
                        if x not in extra_amr:
                            extra_amr.append(x)
                session.extra_amr = extra_amr
                if self.access_group == config.sso_access_group \
                and self.sso_challenge:
                    session.set_sso_challenge(self.sso_challenge)
                # Invoke method to create child sessions which also creates
                # parent session so we need no session.add() here. Child
                # sessions are always created regardless if sessions are
                # enabled for each child.
                add_status = session.create_child_sessions(offline_data_key=self.offline_data_key)
                if not add_status:
                    # The session could not be written: no login.
                    self.session_not_written = True
                    return
                if add_status:
                    # Call exists() to fill in all session variables.
                    session.exists()
                    # Set log_session_id to new created session_id with info tag
                    # that its new.
                    self.log_session_id = f"new:{session.session_id}"
                    # Add session as child of REALM session if this is a SOTP
                    # request.
                    if self.found_sotp:
                       log_msg = _("Adding session '{session_name}' as child session of '{auth_session_name}'.", log=True)[1]
                       log_msg = log_msg.format(session_name=session.name, auth_session_name=self.auth_session.name)
                       self.logger.info(log_msg)
                       if not self.auth_session.add_child_session(session.uuid):
                           # A logout of the REALM session would not
                           # reach it: no login.
                           self.auth_session._remove_unlinked_child(session)
                           self.session_not_written = True
                           return
                # Set session created for this request.
                self.auth_session = session
                self.request_cacheable = True

    def reset_user_fail_counter(self):
        """ Reset users failed login counter. """
        # Get fail count for this user/group.
        fail_count = self.user.failcount(self.access_group)
        if fail_count == 0:
            return
        log_msg = _("Resetting login fail count for '{user_name}/{access_group}' from '{fail_count}' to 0.", log=True)[1]
        log_msg = log_msg.format(user_name=self.user.name, access_group=self.access_group, fail_count=fail_count)
        self.logger.info(log_msg)
        try:
            # A login that went through after failed ones is no change
            # somebody made to the user, so no changelog entry. It would
            # not be stored either: the user is not written here, only
            # its failed logins are removed.
            self.user.unblock(self.access_group,
                            force=True,
                            verify_acls=False,
                            run_policies=False,
                            changelog=False)
        except Exception as e:
            log_msg = _("Error resetting login fail count: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.critical(log_msg)
            config.raise_exception()

    def build_log_message(self):
        """ Build log message. """
        # Set variables to build final log entry.
        log_username = None
        log_auth_type = None
        log_token_name = None
        log_access_group = None
        log_client = None
        log_client_ip = None
        log_client = None
        log_client_ip = None
        log_session_id = None
        log_vlan = None
        if self.user:
            log_username = self.user.name
        if self.auth_type:
            log_auth_type = self.auth_type
        if self.auth_token:
            log_token_name = self.auth_token.name
            if self.temp_password_auth:
                log_token_name = f"{log_token_name} (temp)"
        if self.user.type != "user":
            log_token_name = self.user.mac_address
        if self.auth_group:
            log_access_group = self.auth_group.name
        if self.client:
            log_client = self.client
        if self.client_ip:
            log_client_ip = self.client_ip
        if self.host:
            log_client = self.host
        if self.host_ip:
            log_client_ip = self.host_ip
        if self.auth_session:
            log_session_id = self.auth_session.session_id
        if self.vlan:
            log_vlan = self.vlan

        log_message = f"{self.auth_message}: user={log_username} token={log_token_name} access_group={log_access_group} client={log_client} client_ip={log_client_ip} auth_type={log_auth_type} session={log_session_id} vlan={log_vlan}"
        return log_message

    def authenticate(self, user, auth_type="clear-text",
        auth_mode="auto", peer=None, realm_login=False, realm_logout=False,
        login_interface=None, reneg=None, reneg_salt=None, rsp_hash_type=None,
        unlock=False, session_logout=False, password=None, challenge=None,
        response=None, smartcard_data=None, token_auth_data=None, client=None,
        client_ip=None, access_group=None, user_token=None, src_token=None,
        count_fails=None, host_type=None, host=None, host_ip=None, replace_sessions=None,
        allowed_token_types=None, require_pass_types=None, redirect_challenge=None,
        authorize_host=True, share=None, allow_sotp_reuse=False,
        redirect_response=None, gen_jwt=None, jwt_challenge=None, sotp_ag_auth=None,
        rsp_kex_offer=None, verify_host=True, check_sotp=None, require_sotp_auth=False,
        client_offline_enc_type=None, jwt_reason=None, verify_jwt_ag=True,
        auth_group=None, auth_client=None, oidc_context=False, oidc_scope="",
        oidc_nonce=None, oidc_redirect_uri=None, oidc_code_challenge=None,
        oidc_code_challenge_method=None, oidc_skip_backchannel_client=None,
        oidc_skip_backchannel=False, extra_amr=None, otp_push_id=None,
        sso_challenge=None):
        """
        Try to authenticate user:
            auth_type can be clear-text, mschap or ssh:
                - clear-text: you have to pass a cleartext password:
                    password=mypass
                - mschap: you have to pass a MSCHAP challenge and response in hex form:
                    challenge=977614e28d995326
                    response=1327dd6f5a1b45a9198074f26114f52ae9af30130c7fe77e)
                - ssh: ssh public/private key challenge/response authentication
            auth_mode can be one of the following:
                - static: try to verify against all static password tokens
                - otp: try to verify against all OTP tokens
                - ssh: verify ssh challenge/response with optional OTP
                - auto: determine auth mode on token type
            realm_login can be True or False
                - if set to True a RSP (realm session password) and optionally
                  offline tokens are returned on success.
            realm_logout can be True or False and indicates a realm logout request
            client must be a valid client name
            client_ip must be an client IP
                - if client name is set and client has an one or more IPs the
                  request IP must match to one of those addresses.
                - if client name is not set we try to get the client name via
                  the client IP of the request. in this case only one client
                  must have this IP assigned.
            access_group must be a valid accessgroup name
                - the accessgroup is used to control access
                  and get session parameters.
            user_token must be a valid token name
                - if specified authentication is only tried with the given token
            count_fails can be True or False
                - specifies if a failed authentication should count up failcount
                  of user
            allowed_token_types must be a list of allowed token types for this request
            require_pass_types must be a list of allowed token types for this request
            gen_jwt can be True of False
                - specifies if we should generated a JWT on successful auth.
            jwt_challenge must be a string
                - optional challenge that will be added to the JWT payload
            oidc_context: when True, this auth came in via /authorize
                of the OIDC OP. The credential check runs as usual;
                on success an OIDCSession is created as a child of
                the SSO session and an auth code is issued. The auth
                response then carries `oidc_authcode` and
                `oidc_session_uuid` for the web layer to redirect
                the RP with. ``client`` must be set to the OIDC RP's
                Client name -- it becomes auth_client.
            oidc_scope, oidc_nonce, oidc_redirect_uri,
            oidc_code_challenge, oidc_code_challenge_method:
                values from the /authorize request. Persisted on the
                OIDCSession for /token to validate against later.
        """
        string_vars = {
                'password'                  : password,
                'challenge'                 : challenge,
                'response'                  : response,
                'auth_type'                 : auth_type,
                'auth_mode'                 : auth_mode,
                'access_group'              : access_group,
                'client'                    : client,
                'client_ip'                 : client_ip,
                'host'                      : host,
                'host_ip'                   : host_ip,
                'host_type'                 : host_type,
                'user_token'                : user_token,
                'src_token'                 : src_token,
                'client_offline_enc_type'   : client_offline_enc_type,
                }

        # Make sure some variables are strings (e.g. a numeric OTP)
        for x in string_vars:
            val = string_vars[x]
            if val != None and not isinstance(val, bool):
                string_vars[x] = str(val)

        # Set request variables.
        self.user = user
        self.user_is_admin = False
        self.password = string_vars['password']
        self.user_token = string_vars['user_token']
        self.src_token = string_vars['src_token']
        self.peer = peer
        self.challenge = string_vars['challenge']
        self.response = string_vars['response']
        self.auth_type = string_vars['auth_type']
        self.auth_mode = string_vars['auth_mode']
        self.check_sotp = check_sotp
        self.require_sotp_auth = require_sotp_auth
        self.sotp_ag_auth = sotp_ag_auth
        self.verify_jwt_ag = verify_jwt_ag
        self.smartcard_data = smartcard_data
        self.token_auth_data = token_auth_data
        # The PIN of a tiqr token, asked after the phone answered. With
        # it a wrong one counts as a failed login like a wrong password:
        # whoever tries it got through the phone first, so it is no lever
        # to lock anybody out.
        self.tiqr_pin = None
        if isinstance(token_auth_data, dict):
            self.tiqr_pin = token_auth_data.get('pin')
        # The push ID of an OTP an otp_push token sent, for a login that
        # has the OTP as its password. Only with user_token.
        self.otp_push_id = otp_push_id
        # The one of the OTP this request had sent.
        self.sent_push_id = None
        # What the site of the token said, see verify_push_remote().
        self.push_answer = None
        # amr values the caller vouches for, for the session this makes:
        # a factor the site of a token of another site checked (the PIN
        # of a tiqr token), see Session.extra_amr. A PIN checked here is
        # added in create_user_sessions().
        self.extra_amr = list(extra_amr or [])
        # The challenge in the SSO JWT of a portal login. The session it
        # makes is bound to it, see Session.set_sso_challenge().
        self.sso_challenge = sso_challenge
        self.vlan = None
        self.share = share
        self.authorize_host = authorize_host
        self.realm_login = realm_login
        self.realm_logout = realm_logout
        self.unlock = unlock
        self.temp_password_auth = False
        # The session of a login that worked could not be written or
        # not be added to the REALM session, see create_user_sessions().
        self.session_not_written = False
        self.login_interface = login_interface
        self.access_group = string_vars['access_group']
        self.client = string_vars['client']
        self.client_ip = string_vars['client_ip']
        self.host = string_vars['host']
        self.host_ip = string_vars['host_ip']
        self.host_type = string_vars['host_type']
        self.verify_host = verify_host
        self.replace_sessions = replace_sessions
        self.count_fails = count_fails
        self.redirect_challenge = redirect_challenge
        self.redirect_response = redirect_response
        self.jwt = None
        # The auth type alone says whether this is a JWT auth: a second
        # flag could say otherwise and skip the user tokens without the
        # JWT being verified.
        self.jwt_auth = self.auth_type == "jwt"
        self.jwt_reason = jwt_reason
        self.jwt_challenge = jwt_challenge
        self.request_cacheable = False
        self.client_offline_enc_type = string_vars['client_offline_enc_type']
        # OIDC /authorize context. When True the success path also
        # builds an OIDCSession + authcode under the SSO session.
        self.oidc_context = oidc_context
        self.oidc_scope = oidc_scope or ""
        self.oidc_nonce = oidc_nonce
        self.oidc_redirect_uri = oidc_redirect_uri
        self.oidc_code_challenge = oidc_code_challenge
        self.oidc_code_challenge_method = oidc_code_challenge_method
        # On SSO-logout, skip back-channel notify for this client UUID
        # (set when /end_session triggered the SLP cascade; the
        # initiating RP already cleaned up locally and notifying it
        # back would just produce HTTP 4xx noise).
        self.oidc_skip_backchannel_client = oidc_skip_backchannel_client
        self.oidc_skip_backchannel = oidc_skip_backchannel
        if gen_jwt is None:
            if self.jwt_challenge:
                self.gen_jwt = True
            else:
                self.gen_jwt = None
        else:
            self.gen_jwt = gen_jwt

	    # Check if we have to log authentication data for this request.
        if isinstance(config.log_auth_data, bool):
            self.log_auth_data = config.log_auth_data
        elif isinstance(config.log_auth_data, list):
            if self.user.name in config.log_auth_data:
                self.log_auth_data = True
            else:
                self.log_auth_data = False

        # Hold DB session through auth requests — only for authd, which
        # serves one request per worker (no thread parallelism). In other
        # daemons (e.g. mgmtd) the worker spawns job threads that would
        # otherwise share this process-global session and corrupt the
        # MySQL packet sequence ("Packet sequence number wrong").
        if config.proc_mode == "multiprocessing":
            if config.daemon_name == "authd":
                if not config.session:
                    _index = config.get_index_module()
                    config.session = _index.get_db_connection()

        # Will be set to True if authentication was successful.
        self.auth_status = False
        # Indicates that authentication has failed and there is no need to try
        # again (e.g. with other token).
        self.auth_failed = False
        # Will hold auth message. default is failed.
        self.auth_message = "AUTH_FAILED"
        # Will hold the access_group (instance) for this request.
        self.auth_group = auth_group
        # Will hold the session (instance) for this request.
        self.auth_session = None
        # Will hold the session UUID assigned to a new session.
        self.new_session_uuid = None
        # Will hold encryption key for secure handling of offline
        # token data (e.g. used OTPs)
        self.offline_data_key = None
        # Will hold the token (instance) that authenticated the user.
        self.auth_token = None
        # Will hold the token that is used to verify passwords etc. For linked
        # tokens this is the destination token the "link" token points to. For
        # normal tokens this will be set to auth_token.
        self.verify_token = None
        # Will hold the client (instance) of this request.
        self.auth_client = auth_client
        # Will hold the peer host/node (instance) of this request.
        self.auth_host = None
        # Will hold all allowed token types for this request.
        self.allowed_token_types = allowed_token_types
        # Will hold all allowed pass types for this request.
        self.require_pass_types = require_pass_types
        # Users default token to be verified first.
        self.user_default_token = None
        # Will hold a list of user static-password tokens that could be used to
        # authenticate this request.
        self.valid_user_tokens_static = []
        # Of the tokens that could authenticate this request, the ones
        # that say a failed attempt is worth counting (Token.count_fails).
        self.count_fails_tokens = []
        # Will hold a list of user OTP tokens that could be used to authenticate
        # this request.
        self.valid_user_tokens_otp = []
        # Will hold a list of user script_static tokens that could be used to
        # authenticate this request.
        self.valid_user_tokens_script_static = []
        # Will hold a list of user script_otp tokens that could be used to
        # authenticate this request.
        self.valid_user_tokens_script_otp = []
        # Will hold a list of user otp_push tokens that could be used to
        # authenticate this request.
        self.valid_user_tokens_otp_push = []
        # Will hold a list of user ssh tokens that could be used to
        # authenticate this request.
        self.valid_user_tokens_ssh = []
        # Will hold a list of user smartcard tokens that could be used to
        # authenticate this request.
        self.valid_user_tokens_smartcard = []
        # Will hold a list of user tiqr tokens that could be used to
        # authenticate this request.
        self.valid_user_tokens_tiqr = []
        # Will hold all link tokens.
        self.valid_user_tokens_link = []
        # Will hold a list of user dot1x tokens that could be used to
        # authenticate this request.
        self.valid_user_tokens_dot1x = []
        # Tokens with temp password set.
        self.temp_pass_tokens = []
        # Will to hold realm session password.
        self.rsp = None
        # Indicates that the password is a SOTP.
        self.found_sotp = False
        # Indicates that this is a session renegotiation request.
        self.session_reneg = reneg
        self.reneg_type = None
        self.reneg_salt = reneg_salt
        # Will hold password hash.
        self.password_hash = None
        self.pass_hash_params = None
        # Will hold NT hash of the request password.
        self.nt_hash = None
        # Will hold a one iteration hash of the password which is used for
        # REALM sessions and to check for already used SOTP.
        self.one_iter_hash = None
        # Will hold NT Key (if this is an MSCHAP request)
        self.nt_key = None
        # Will hold the SOTP.
        self.auth_sotp = None
        # Will hold the SLP.
        self.auth_slp = None
        # Will hold the SRP.
        self.auth_srp = None
        # Will hold all checked password hashes. (e.g checked for already used SOTP)
        self.checked_hashes = []
        # Indicates if we should verify sessions.
        self.verify_sessions = True
        # Indicates if we should create sessions.
        self.create_sessions = True
        # Will be set to True if this is a session logout request.
        self.session_logout = session_logout
        # Will be set to True if this is a session refresh request.
        self.session_refresh = False
        # Supported RSP hash types.
        self.rsp_hash_types = ['PBKDF2']
        # Allow reuse of SOTPs.
        self.allow_sotp_reuse = allow_sotp_reuse
        # Get audit logger.
        self.audit_logger = config.audit_logger

        if rsp_hash_type:
            if rsp_hash_type not in self.rsp_hash_types:
                log_msg = _("Unsupported RSP hash type: {hash_type}", log=True)[1]
                log_msg = log_msg.format(hash_type=rsp_hash_type)
                raise OTPmeException(log_msg)
        self.rsp_hash_type = rsp_hash_type

        if self.realm_login:
            if self.access_group != config.realm_access_group:
                msg = _("Realm login requests must have accessgroup 'REALM' set.")
                raise OTPmeException(msg)
            if not self.host_type or not self.host or not self.host_ip:
                msg = _("Realm login requests must contain 'host_type', 'host' and 'host_ip'.")
                raise OTPmeException(msg)
            self.auth_message = "REALM_LOGIN_FAILED"
            self.verify_sessions = False

        if self.realm_logout:
            self.count_fails = False
            if self.access_group != config.realm_access_group:
                msg = _("Realm logout requests must have accessgroup 'REALM' set.")
                raise OTPmeException(msg)
            if not self.host or not self.host_ip:
                msg = _("Realm logout requests must contain 'host_type', 'host' and 'host_ip'.")
                raise OTPmeException(msg)
            self.auth_message = "REALM_LOGOUT_FAILED"

        # We do not check policies on screen unlock (e.g. to allow screen
        # unlock while login is restricted by policy). Policies were run
        # on realm login.
        self.check_policies = True
        if self.unlock:
            log_msg = _("This is a screen unlock request.", log=True)[1]
            self.logger.info(log_msg)
            self.check_policies = False
        # We do not check policies on realm logout.
        if self.realm_logout:
            self.check_policies = False
        if self.session_logout:
            self.check_policies = False

        # Check if we got a valid client/host.
        self.get_client()

        # Check user status.
        if self.user.type == "user":
            self.check_user()

        # Handle accessgroup.
        self.check_accessgroup()

        if self.host_type:
            if self.host_type != "node" and self.host_type != "host":
                msg = _("Unknown host type: {host_type}")
                msg = msg.format(host_type=self.host_type)
                raise OTPmeException(msg)

        if self.auth_type == "mschap":
            log_msg = _("Processing MSCHAP authentication request.", log=True)[1]
            self.logger.debug(log_msg)
            if self.challenge:
                if len(self.challenge) != 16:
                    self.auth_message = "AUTH_INVALID_MSCHAP_CHALLENGE"
                    self.auth_failed = True
            else:
                self.auth_message = "AUTH_MISSING_MSCHAP_CHALLENGE"
                self.auth_failed = True

            if self.response:
                if len(self.response) != 48:
                    self.auth_message = "AUTH_INVALID_MSCHAP_RESPONSE"
                    self.auth_failed = True
            else:
                self.auth_message = "AUTH_MISSING_MSCHAP_RESPONSE"
                self.auth_failed = True

        elif self.auth_type == "clear-text":
            log_msg = _("Processing clear-text authentication request.", log=True)[1]
            self.logger.debug(log_msg)
            if not self.password:
                self.auth_message = "AUTH_MISSING_PASS"
                self.auth_failed = True

        elif self.auth_type == "ssh":
            log_msg = _("Processing SSH authentication request.", log=True)[1]
            self.logger.debug(log_msg)
            # When doing SSH authentication we cannot verify sessions.
            self.verify_sessions = False
            # We can only create sessions when using SSH tokens to do realm
            # logins.
            self.create_sessions = False

            if not self.challenge:
                self.auth_message = "AUTH_MISSING_SSH_CHALLENGE"
                self.auth_failed = True

            if not self.response:
                self.auth_message = "AUTH_MISSING_SSH_RESPONSE"
                self.auth_failed = True

        elif self.auth_type == "smartcard":
            log_msg = _("Processing smartcard authentication request.", log=True)[1]
            self.logger.debug(log_msg)
            # When doing smartcard authentication we cannot verify sessions.
            self.verify_sessions = False
            # We can only create sessions when using smartcard tokens to do realm
            # logins or SSO logins.
            self.create_sessions = False
            if self.access_group == config.sso_access_group:
                self.create_sessions = True
            if not self.smartcard_data:
                self.auth_message = "AUTH_MISSING_SMARTCARD_DATA"
                self.auth_failed = True

        elif self.auth_type == "tiqr":
            log_msg = _("Processing tiqr authentication request.", log=True)[1]
            self.logger.debug(log_msg)
            # Same as smartcard above: no session to verify against, and
            # a session is only created for a realm or SSO login.
            self.verify_sessions = False
            self.create_sessions = False
            if self.access_group == config.sso_access_group:
                self.create_sessions = True
            if not self.token_auth_data:
                self.auth_message = "AUTH_MISSING_TOKEN_AUTH_DATA"
                self.auth_failed = True

        elif self.auth_type == "jwt":
            # When doing JWT authentication we cannot verify sessions.
            self.verify_sessions = False
            if not self.redirect_challenge:
                self.auth_message = "AUTH_MISSING_REDIRECT_CHALLENGE"
                self.auth_failed = True

            if not self.redirect_response:
                self.auth_message = "AUTH_MISSING_REDIRECT_RESPONSE"
                self.auth_failed = True

        else:
            log_msg = _("Received invalid auth type: {auth_type}", log=True)[1]
            log_msg = log_msg.format(auth_type=self.auth_type)
            self.logger.warning(log_msg)
            self.auth_message = "AUTH_INVALID_AUTH_TYPE"
            self.auth_failed = True

        if not self.auth_mode in self.valid_auth_modes:
            log_msg = _("Received invalid auth mode: {auth_mode}", log=True)[1]
            log_msg = log_msg.format(auth_mode=self.auth_mode)
            self.logger.warning(log_msg)
            self.auth_message = "AUTH_INVALID_AUTH_MODE"
            self.auth_failed = True

        # FIXME: do we need a better solution for this? do we want to allow sessions in REALM accessgroup other client types than hosts/nodes??
        # Do not create sessions for REALM group if this is not a realm_login
        # requests. This is needed to allow e.g. unlocking of a KDE session
        # (pam_otpme) without adding a new session.
        if self.access_group == config.realm_access_group \
        and not (self.realm_login or self.realm_logout):
            self.create_sessions = False

        if not self.auth_failed and self.auth_status is False:
            # Generate hash to be used for REALM sessions and to check for used
            # SOTP. Six digits are not enough for that, the push ID makes
            # it one of its own.
            if self.otp_push_id and not self.one_iter_hash:
                self.one_iter_hash = self.get_one_iter_hash(f"otp-push:{self.otp_push_id}:{self.password}")
            if self.password and not self.one_iter_hash:
                self.one_iter_hash = self.get_one_iter_hash(self.password)
            # Each wrong tiqr PIN counted once, as a wrong password.
            if self.tiqr_pin and not self.one_iter_hash:
                self.one_iter_hash = self.get_one_iter_hash(f"tiqr-pin:{self.tiqr_pin}")

            # Check if the request contains an already used SOTP.
            if not self.auth_failed and not self.auth_status:
                if self.access_group == config.realm_access_group:
                    if not self.session_logout and not self.realm_logout:
                        if not self.allow_sotp_reuse:
                            self.check_used()

        # Try to verify request against existing session if enabled.
        if not self.auth_failed:
            # Verify sessions.
            self.verify_user_sessions()

        # If this is a logout-request...
        if self.session_logout:
            # Set auth_failed because we dont want to allow logins using SLPs.
            self.auth_failed = True
            # But we dont want a logout request to be counted as failed login.
            self.count_fails = False
            if self.realm_logout:
                log_msg = _("Realm logout request. Removing session '{session_name}'", log=True)[1]
                log_msg = log_msg.format(session_name=self.auth_session.name)
                self.logger.info(log_msg)
                logout_ok = "REALM_LOGOUT_OK"
                logout_failed = "REALM_LOGOUT_FAILED"
            else:
                if self.auth_session:
                    log_msg = _("Logout request. Removing session '{session_name}'", log=True)[1]
                    log_msg = log_msg.format(session_name=self.auth_session.name)
                    self.logger.info(log_msg)
                logout_ok = "SESSION_LOGOUT_OK"
                logout_failed = "SESSION_LOGOUT_FAILED"
            # Delete session if this is a logout request. OK only once
            # it is gone: it was set before the delete, whose result
            # nobody looked at, and a failed one was a logout that
            # worked. No session for the SLP is a logout too -- the
            # session is gone already.
            self.auth_message = logout_ok
            if self.auth_session:
                delete_failed = self.delete_logout_session(self.auth_session)
                if delete_failed:
                    self.auth_message = logout_failed
            # On session logout authentication fails but the action was
            # successful. Thus loglevel INFO is sufficient.
            self.error_log_method = self.logger.info

        # If session verification did not succeed and this is not a JWT auth,
        # check for user from other site.
        if not self.auth_status and not self.auth_failed and not self.jwt_auth:
            if self.user.site_uuid != config.site_uuid and not self.session_reneg:
                if config.site_uuid not in self.user_site.trusted_sites:
                    # If we do not have users secrets/tokens auth must fail.
                    self.auth_failed = True
                    self.auth_message = "AUTH_FAILED_WRONG_SITE_AUTH"

        if not self.realm_logout:
            if not self.auth_failed:
                # Create session UUID for a new session that may be
                # added. This is needed before verifying user tokens
                # because the session UUID will be added to any used
                # OTP/token counter object by the token.verify() method.
                # We need this to handle offline token data sync in a
                # secure manner (see offline_data_key below).
                self.new_session_uuid = stuff.gen_uuid()
            if not self.auth_failed and self.auth_status is False:
                if self.user.type == "user" and not self.jwt_auth:
                    # Get user tokens that are valid for this request.
                    self.get_user_tokens()
        # Handle JWT (cross-site) authentication.
        if self.auth_type == "jwt":
            # No need to count failed logins for JWT requests.
            self.count_fails = False
            self.verify_jwt()

        if self.realm_login:
            if self.user.type == "user":
                if self.client_offline_enc_type:
                    # Generate key used to encrypt used OTPs/token counters
                    # on client side when doing offline logins. This key is
                    # also added to the server session and used by syncd to
                    # en-/decrypt objects when syncing with client hosts.
                    try:
                        enc_mod = config.get_encryption_module(self.client_offline_enc_type)
                    except Exception as e:
                        msg = _("Unable to load offline encryption: {error}")
                        msg = msg.format(error=e)
                        raise OTPmeException(msg) from e
                    try:
                        self.offline_data_key = enc_mod.gen_key()
                    except Exception as e:
                        msg = _("Failed to generate offline encryption key: {error}")
                        msg = msg.format(error=e)
                        raise OTPmeException(msg) from e

        # Verify hosts/devices.
        if not self.auth_failed and self.auth_status is False:
            if self.user.type != "user":
                self.count_fails = False
                # The switch may send the address in any form, and one
                # set before it was normalized may be in upper case, see
                # stuff.normalize_mac().
                own_mac = stuff.normalize_mac(self.user.mac_address)
                if own_mac and own_mac == stuff.normalize_mac(password):
                    if self.user.type == "host":
                        dev_is_valid = self.auth_group.is_assigned_host(self.user.uuid)
                        if not dev_is_valid:
                            log_msg = _("Host '{host_name}' is not in accessgroup '{access_group}'. Authentication will fail.", log=True)[1]
                            log_msg = log_msg.format(host_name=self.user.name, access_group=self.access_group)
                            self.logger.warning(log_msg)
                    elif self.user.type == "device":
                        dev_is_valid = self.auth_group.is_assigned_device(self.user.uuid)
                        if not dev_is_valid:
                            log_msg = _("Device '{dev_name}' is not in accessgroup '{access_group}'. Authentication will fail.", log=True)[1]
                            log_msg = log_msg.format(dev_name=self.user.name, access_group=self.access_group)
                            self.logger.warning(log_msg)
                    else:
                        msg = _("Unknown MAC auth device type: {dev_type}")
                        msg = msg.format(dev_type=self.user.type)
                        raise OTPmeException(msg)
                    if dev_is_valid:
                        self.auth_status = True
                        self.create_sessions = False
                        self.auth_message = "AUTH_OK_MAC"
                        # Get VLAN we will return in rlm_python module.
                        self.vlan = self.get_vlan(self.user)
                    else:
                        self.auth_failed = True
                        self.auth_message = "AUTH_FAILED_MAC"
                else:
                    self.auth_failed = True
                    self.auth_message = "AUTH_FAILED_MAC"

        # Verify default token first.
        if not self.auth_failed and self.auth_status is False:
            if self.user_default_token:
                log_msg = _("Verifying user default token...", log=True)[1]
                self.logger.debug(log_msg)
                self.verify_user_tokens(tokens=[self.user_default_token])

        # Verify OTP push tokens second.
        if not self.auth_failed and self.auth_status is False:
            if self.valid_user_tokens_otp_push:
                log_msg = _("Verifying otp_push tokens...", log=True)[1]
                self.logger.debug(log_msg)
                self.verify_user_tokens(tokens=self.valid_user_tokens_otp_push)

        # Verify OTP tokens
        # FIXME: Currently we need to check OTP tokens first because they may
        #        be used as a second factor token (e.g. with password tokens)
        #        and when verifying the OTP will be added to the list of
        #        already used OTPs to prevent brute force attacks against the
        #        static password (e.g .with a stolen OTP) and thus the second
        #        verification (not as second factor token) will fail.
        if not self.auth_failed and self.auth_status is False:
            if self.valid_user_tokens_otp:
                log_msg = _("Verifying OTP tokens...", log=True)[1]
                self.logger.debug(log_msg)
                self.verify_user_tokens(tokens=self.valid_user_tokens_otp)

        # Verify "password" tokens before U2F tokens because they may use a U2F
        # token as second factor token.
        if not self.auth_failed and self.auth_status is False:
            if self.valid_user_tokens_static:
                log_msg = _("Verifying static password tokens...", log=True)[1]
                self.logger.debug(log_msg)
                self.verify_user_tokens(tokens=self.valid_user_tokens_static)

        # Verify SSH tokens before U2F tokens because they may use a U2F token
        # as second factor token.
        if not self.auth_failed and self.auth_status is False:
            if self.valid_user_tokens_ssh:
                log_msg = _("Verifying SSH tokens...", log=True)[1]
                self.logger.debug(log_msg)
                self.verify_user_tokens(tokens=self.valid_user_tokens_ssh)

        # Verify smartcard tokens.
        if not self.auth_failed and self.auth_status is False:
            if self.valid_user_tokens_smartcard:
                log_msg = _("Verifying smartcard tokens...", log=True)[1]
                self.logger.debug(log_msg)
                self.verify_user_tokens(tokens=self.valid_user_tokens_smartcard)

        # Verify tiqr tokens.
        if not self.auth_failed and self.auth_status is False:
            if self.valid_user_tokens_tiqr:
                log_msg = _("Verifying tiqr tokens...", log=True)[1]
                self.logger.debug(log_msg)
                self.verify_user_tokens(tokens=self.valid_user_tokens_tiqr)

        # Verify dot1x tokens.
        if not self.auth_failed and self.auth_status is False:
            if self.valid_user_tokens_dot1x:
                log_msg = _("Verifying dot1x tokens...", log=True)[1]
                self.logger.debug(log_msg)
                self.verify_user_tokens(tokens=self.valid_user_tokens_dot1x)

        # Verify script_static tokens.
        if not self.auth_failed and self.auth_status is False:
            if self.valid_user_tokens_script_static:
                log_msg = _("Verifying script_static tokens...", log=True)[1]
                self.logger.debug(log_msg)
                self.verify_user_tokens(tokens=self.valid_user_tokens_script_static)

        # Verify script_otp tokens.
        if not self.auth_failed and self.auth_status is False:
            if self.valid_user_tokens_script_otp:
                log_msg = _("Verifying script_otp tokens...", log=True)[1]
                self.logger.debug(log_msg)
                self.verify_user_tokens(tokens=self.valid_user_tokens_script_otp)

        # Verify link tokens.
        if not self.auth_failed and self.auth_status is False:
            if self.valid_user_tokens_link:
                log_msg = _("Verifying link tokens...", log=True)[1]
                self.logger.debug(log_msg)
                self.verify_user_tokens(tokens=self.valid_user_tokens_link)

        if not self.auth_failed and self.auth_status is False:
            if self.temp_pass_tokens:
                log_msg = _("Verifying temp password tokens...", log=True)[1]
                self.logger.debug(log_msg)
                for token in self.temp_pass_tokens:
                    temp_passwords_allowed = token.get_config_parameter('allow_temp_passwords')
                    if not temp_passwords_allowed:
                        continue
                    self.verify_user_token(token=token, temp=True)

        # Check if we have a auth token.
        if self.user.type == "user":
            if not self.auth_token and not self.auth_failed:
                log_msg = _("Found no valid auth token.", log=True)[1]
                self.logger.error(log_msg)
                self.auth_failed = True
                if self.realm_login:
                    self.auth_message = "LOGIN_FAILED_NO_TOKEN"
                else:
                    self.auth_message = "AUTH_FAILED_NO_TOKEN"

        # Check policies.
        if not self.auth_failed:
            authorize_host = False
            authorize_token = False
            authorize_client = False
            if self.check_policies and self.auth_token:
                authorize_token = True
                if self.auth_host:
                    if self.auth_host.site == config.site:
                        authorize_host = True
                    if not self.authorize_host:
                        authorize_host = False
                if self.auth_client:
                    authorize_client = True
                if self.user.type != "user":
                    authorize_host = False
                    authorize_token = False
                    authorize_client = False
            try:
                if authorize_token:
                    # Check token policies.
                    self.auth_token.run_policies("authorize",
                                            token=self.auth_token)
                    # Check user policies.
                    self.user.run_policies("authorize",
                                        token=self.auth_token)
                    # Check accessgroup policies.
                    self.auth_group.run_policies("authorize",
                                            token=self.auth_token)
                # Check host/node/client role/group policies.
                if authorize_host:
                    self.auth_host.authorize_token(self.auth_token,
                                                self.login_interface)
                if authorize_client:
                    self.auth_client.authorize_token(self.auth_token)
            except PolicyException as e:
                log_msg = str(e)
                self.logger.warning(log_msg)
                self.auth_failed = True
                self.count_fails = False
                self.auth_message = "AUTH_DENIED_BY_POLICY"
            except LoginsLimited as e:
                log_msg = str(e)
                self.logger.warning(log_msg)
                self.auth_failed = True
                self.count_fails = False
                self.auth_message = "LOGINS_LIMITED"
            except Exception as e:
                config.raise_exception()
                log_msg = _("Internal server error", log=True)[1]
                log_msg = f"{log_msg}: {e}"
                self.logger.critical(log_msg)
                self.auth_failed = True
                self.count_fails = False
                self.auth_message = "AUTH_INTERNAL_SERVER_ERROR"

        # Log request auth data if enabled. Sensitive fields are written
        # via print() to stdout only — never through self.logger — so
        # they cannot leak into a configured logfile or remote syslog.
        # Under an interactive foreground run (the only time
        # LOG_AUTH_DATA should ever be on) this lands in the terminal;
        # under a daemonized run stdout is typically captured by
        # journald and LOG_AUTH_DATA should stay disabled.
        if self.log_auth_data and (config.loglevel == "DEBUG" or config.debug_enabled):
            log_msg = _("Logging of sensitive authentication data is enabled. You should disable LOG_AUTH_DATA in production environments!!!", log=True)[1]
            self.logger.warning(log_msg)
            print("AUTHENTICATION DATA OF REQUEST:")
            print(f"AUTH_TYPE:        {self.auth_type}")
            print(f"USERNAME:         {self.user.name}")
            if self.password:
                print(f"PASSWORD:         {self.password}")
            if self.password_hash:
                print(f"PASSWORD_HASH:    {self.password_hash}")
            if self.auth_sotp:
                print(f"SOTP:             {self.auth_sotp}")
            if self.auth_srp:
                print(f"SRP:              {self.auth_srp}")
            if self.auth_slp:
                print(f"SLP:              {self.auth_slp}")
            if self.challenge:
                print(f"CHALLENGE:        {self.challenge}")
            if self.response:
                print(f"RESPONSE:         {self.response}")
            if self.nt_key:
                print(f"NT_KEY:           {self.nt_key}")

        # If max_sessions is set for this group we have to check if we need to
        # remove other sessions.
        if not self.auth_failed:
            if self.auth_group.max_sessions > 0:
                if self.create_sessions or self.oidc_context or self.realm_login:
                    if not self.realm_logout:
                        self.check_max_sessions()

        # If authentication was successful.
        rsp_kex = None
        rsp_kex_reply = None
        if self.auth_status is True and self.auth_failed is False:
            # Handle realm logins.
            if self.realm_login:
                if not rsp_kex_offer:
                    msg = (_("Authentication request misses key exchange offer."))
                    raise AuthFailed(msg)
                # Session creation must be enabled for realm logins.
                self.create_sessions = True
                log_msg = _("Generating RSP...", log=True)[1]
                self.logger.debug(log_msg)
                # Generate realm session password via key exchange
                # (encryption/kex.py), bound to its transcript.
                try:
                    rsp_kex, \
                    rsp_kex_reply, \
                    kex_secret, \
                    kex_transcript = kex.respond(rsp_kex_offer)
                except Exception as e:
                    msg = _("RSP key exchange failed: {error}")
                    msg = msg.format(error=e)
                    raise AuthFailed(msg) from e
                self.rsp = sotp.derive_rsp(secret=kex_secret.hex(),
                                        hash_type=self.rsp_hash_type,
                                        salt=kex_transcript.hex())
                rsp_hash = self.get_one_iter_hash(self.rsp)
                # Set password hash to realm session password hash.
                self.password_hash = rsp_hash

            # Build JWT.
            if self.gen_jwt:
                reason = "REALM_AUTH"
                if self.realm_login:
                    reason = "REALM_LOGIN"
                if self.session_reneg:
                    reason = "SESSION_RENEG"
                if self.session_refresh:
                    reason = "SESSION_REFRESH"
                my_site = backend.get_object(object_type="site",
                                            uuid=config.site_uuid)
                jwt_valid = my_site.get_config_parameter("auth_jwt_valid")
                try:
                    jwt_valid = units.time2int(jwt_valid, time_unit="s")
                except Exception as err:
                    msg = _("Invalid auth JWT validity.")
                    raise ValueError(msg) from err
                now = time.time()
                accessgroup = f"{config.site}/{self.access_group}"
                jwt_data = {
                        'realm'             : config.realm,
                        'site'              : config.site,
                        'reason'            : reason,
                        'message'           : self.auth_message,
                        'challenge'         : self.jwt_challenge,
                        'login_time'        : now,
                        'login_token'       : self.auth_token.uuid,
                        'accessgroup'       : accessgroup,
                        'exp'               : now + jwt_valid,
                        }
                self.jwt = jwt.encode(payload=jwt_data,
                                    key=self.site_key,
                                    algorithm='RS256')

            # On session refresh/reneg we are done here.
            if self.session_reneg or self.session_refresh:
                auth_response = {
                        'status'            : True,
                        'token'             : self.auth_token,
                        'jwt'               : self.jwt,
                        'message'           : self.auth_message,
                        }
                # Log final success message.
                log_msg = self.build_log_message()
                self.logger.info(log_msg)
                return auth_response

            # Build auth response.
            auth_response = {
                'status'            : True,
                'login_time'        : time.time(),
                'message'           : self.auth_message,
                'token'             : self.auth_token,
                'jwt'               : self.jwt,
                'kex'               : rsp_kex,
                'kex_reply'         : rsp_kex_reply,
                'timeout'           : self.auth_group.session_timeout,
                'unused_timeout'    : self.auth_group.unused_session_timeout,
                'temp_pass_auth'    : self.temp_password_auth,
                }

            if self.auth_type == "mschap":
                if self.peer and self.peer.type == "node":
                    auth_response['nt_key'] = self.nt_key

            # Handle session creation.
            if self.replace_sessions:
                for _slp in self.replace_sessions:
                    self.logout_user_session(_slp)
            self.create_user_sessions()

            # The credentials were right, the backend failed: no login,
            # but not a failed one either, it is not counted.
            if self.session_not_written:
                log_msg = _("Login of user '{user_name}' refused: its session could not be written.", log=True)[1]
                log_msg = log_msg.format(user_name=self.user.name)
                self.logger.warning(log_msg)
                if self.audit_logger:
                    self.audit_logger.warning(f"{config.daemon_name}: {log_msg}")
                return {
                        'status'        : False,
                        'login_time'    : time.time(),
                        'message'       : "AUTH_FAILED",
                        }

            if self.auth_session:
                auth_response['session'] = self.auth_session.uuid
                auth_response['offline_data_key'] = self.offline_data_key
                # The session this request is logged in with, for whatever
                # it writes from here on (audit log). The session_id stays
                # here: it is not the client's to have.
                config.auth_session = self.auth_session.uuid
                config.auth_session_id = getattr(self.auth_session,
                                                'session_id', None)

            # Add share we authenticated for.
            if self.share:
                auth_response['share'] = self.share

            # OIDC /authorize: surface the authcode so the web layer
            # can redirect the RP. The session UUID is internal --
            # callers locate the session via authcode_hash later.
            if self.oidc_context and getattr(self, '_oidc_authcode', None):
                auth_response['oidc_authcode'] = self._oidc_authcode

            # Reset failed login counter for this user/group.
            if self.user.type == "user":
                self.reset_user_fail_counter()

            # Get users login token.
            login_token_uuid = None
            login_token_rel_path = None
            login_token_type = None
            login_token_pass_type = None
            login_token_sso_deploy = None
            login_token_owns_keys = False
            if self.auth_token:
                # ``.type`` resolves to the generic OTPmeObject type
                # ("token"); the specific token type ("fido2", "passkey",
                # "totp", ...) lives in ``.token_type`` and is what
                # consumers actually compare against (see pam.py,
                # otpme_server.py). Anything else here would silently
                # report every login token as the literal string "token".
                login_token_type = self.auth_token.token_type
                login_token_uuid = self.auth_token.uuid
                login_token_rel_path = self.auth_token.rel_path
                login_token_pass_type = self.auth_token.pass_type
                login_token_sso_deploy = self.auth_token.sso_deploy
                if self.auth_token.uuid == self.user.keys_token:
                    login_token_owns_keys = True
            auth_response['login_token'] = login_token_rel_path
            auth_response['login_token_uuid'] = login_token_uuid
            auth_response['login_token_type'] = login_token_type
            auth_response['login_token_pass_type'] = login_token_pass_type
            auth_response['login_token_sso_deploy'] = login_token_sso_deploy
            auth_response['login_token_owns_keys'] = login_token_owns_keys
            # Set private key (yubikey piv only yet) cache time.
            key_cache_time = 0
            if self.user and self.user.type == "user":
                key_cache_time = self.user.key_cache_time
            auth_response['key_cache_time'] = key_cache_time

            login_user_uuid = None
            login_user_name = None
            login_user_site_uuid = None
            login_user_language = None
            if self.user:
                login_user_uuid = self.user.uuid
                login_user_name = self.user.name
                login_user_site_uuid = self.user.site_uuid
                # Only forward the language pref when the user actually
                # set one. Otherwise leave it None so the web layer
                # falls back to the browser's Accept-Language -- a
                # default-only user.language would otherwise pin every
                # session to 'en' regardless of the browser.
                if getattr(self.user, 'language_set', False):
                    login_user_language = self.user.language
            auth_response['login_user_uuid'] = login_user_uuid
            auth_response['login_user_name'] = login_user_name
            auth_response['login_user_site_uuid'] = login_user_site_uuid
            auth_response['login_user_language'] = login_user_language

            if self.realm_login:
                # Get users login script.
                login_script = None
                login_script_uuid = None
                login_script_path = None
                login_script_opts = None
                login_script_signs = None
                if self.user.login_script and self.user.login_script_enabled:
                    x = backend.get_object(object_type="script",
                                    uuid=self.user.login_script)
                    if x:
                        login_script = decode(x.script, "base64")
                        login_script_uuid = x.uuid
                        login_script_path = x.rel_path
                        login_script_opts = self.user.login_script_options
                        login_script_signs = x.signatures.copy()

                auth_response['login_script'] = login_script
                auth_response['login_script_uuid'] = login_script_uuid
                auth_response['login_script_path'] = login_script_path
                auth_response['login_script_opts'] = login_script_opts
                auth_response['login_script_signs'] = login_script_signs

                # Get users key script.
                key_script = None
                key_script_uuid = None
                key_script_path = None
                key_script_opts = None
                key_script_signs = None
                if self.user.key_script:
                    x = backend.get_object(object_type="script",
                                        uuid=self.user.key_script)
                    if x:
                        key_script = decode(x.script, "base64")
                        key_script_uuid = x.uuid
                        key_script_path = x.rel_path
                        key_script_opts = self.user.key_script_options.copy()
                        key_script_signs = x.signatures.copy()

                auth_response['key_script'] = key_script
                auth_response['key_script_uuid'] = key_script_uuid
                auth_response['key_script_path'] = key_script_path
                auth_response['key_script_opts'] = key_script_opts
                auth_response['key_script_signs'] = key_script_signs
                auth_response['key_mode'] = self.user.key_mode
                # Get the users private keys, if the user wants the
                # hosts to hold them (enable_key_caching).
                #
                # Only with key mode "client", where the key is stored
                # as the client wrapped it, with the users key password.
                # So what travels here is what the key script would
                # fetch itself on its first call (otpme-user
                # dump_sign_key -p), and the host can no more use it
                # than it could before -- it saves the round trip and
                # the wait, not the password.
                #
                # In key mode "server" the key never leaves this side:
                # there the server holds the AES key that wraps it, and
                # handing both out would hand out the key itself.
                auth_response['private_keys'] = self.user.get_cacheable_keys()
                # Get shares to mount on client.
                if self.user.auto_mount:
                    shares = stuff.get_user_shares(auth_token=self.auth_token,
                                                    host_uuid=self.peer.uuid)
                    auth_response['shares'] = shares

            # Get SSH private key from token.
            if self.user.type == "user":
                ssh_private_key = None
                if self.verify_token.token_type == "ssh":
                    if self.verify_token._ssh_private_key:
                        log_msg = _("Got SSH private key from token: {token_path}", log=True)[1]
                        log_msg = log_msg.format(token_path=self.verify_token.rel_path)
                        self.logger.debug(log_msg)
                        ssh_private_key = self.verify_token._ssh_private_key
                auth_response['ssh_private_key'] = ssh_private_key

            # Return request cachable status.
            auth_response['request_cacheable'] = self.request_cacheable
            # How long "otpme-auth verify --cache" (FreeRADIUS without
            # the Python module) may answer this request from the cache:
            # what the client allows, and not at all where its auth
            # cache is off -- as the module does it.
            auth_cache_timeout = None
            if self.request_cacheable \
            and self.auth_client \
            and self.auth_client.auth_cache_enabled:
                auth_cache_timeout = self.auth_client.auth_cache_timeout
            auth_response['auth_cache_timeout'] = auth_cache_timeout
            # Return VLAN to be returned by rlm_python.
            if self.vlan:
                auth_response['vlan'] = self.vlan
            # Return SLP.
            if self.auth_session:
                auth_response['slp'] = self.auth_session.slp

            # Update last used timestamps.
            self.user.update_last_used_time()
            if self.auth_token:
                self.auth_token.update_last_used_time()
            if self.auth_client:
                self.auth_client.update_last_used_time()
            if self.auth_host:
                self.auth_host.update_last_used_time()

            if self.realm_login:
                log_msg = _("Realm login successful with token '{token_name}'", log=True)[1]
                log_msg = log_msg.format(token_name=self.auth_token.name)
                self.logger.debug(log_msg)

            # Log final success message.
            ok_message = self.build_log_message()
            log_msg = ok_message
            self.logger.info(log_msg)

            # Audit logging.
            if self.audit_logger:
                audit_msg = f"{config.daemon_name}: {ok_message}"
                self.audit_logger.info(audit_msg)

            # Finally return.
            return auth_response

        logout = False
        if self.realm_logout:
            logout = True
        if self.session_logout:
            logout = True
        if logout:
            # Update last used timestamps for user and token.
            self.user.update_last_used_time()
            # Token may not exist anymore.
            if self.auth_token:
                self.auth_token.update_last_used_time()

            # Log final logout message.
            logout_message = self.build_log_message()
            self.error_log_method(logout_message)

            # Audit logging.
            if self.audit_logger:
                audit_msg = f"{config.daemon_name}: {logout_message}"
                self.audit_logger.info(audit_msg)

            # Logout response.
            auth_response = {
                    'status'        : False,
                    'login_time'    : time.time(),
                    }
            if self.realm_logout:
                auth_response['message'] = self.auth_message
            else:
                auth_response['message'] = "AUTH_FAILED"
            # Finally return.
            return auth_response

        # We want a failed auth request to be counted as failed login, but only
        # if self.count_fails was not modified before.
        if self.count_fails is None:
            self.count_fails = True

        # If we reached this point auth has failed and we can count failed login
        # if enabled and we got an accessgroup and a password hash.
        if self.count_fails:
            if self.auth_group:
                if self.auth_group.max_fail == 0:
                    log_msg = _("Will not count failed logins because of max_fail=0.", log=True)[1]
                    self.logger.warning(log_msg)
                    self.count_fails = False
            else:
                log_msg = _("Cannot count failed login without accessgroup.", log=True)[1]
                self.logger.critical(log_msg)
                self.count_fails = False
            if not self.one_iter_hash:
                log_msg = _("Cannot count failed login without password hash.", log=True)[1]
                self.logger.debug(log_msg)
                self.count_fails = False

        if self.count_fails:
            # Check if this is an clear-text request as we cannot count logon
            # failures per password for MSCHAP sessions (no password hash
            # available)
            if self.auth_type == "clear-text":
                # We only count each failed password once for clear-text
                # requests which makes sense IMHO (e.g. a wrong configured mail
                # client may try very often with the same wrong password. This
                # should not lock a user/access_group)
                self.user.count_fail(self.one_iter_hash,
                                    access_group=self.access_group)
            elif self.auth_type == "mschap":
                # For MSCHAP requests there is no password_hash available
                # because only challenge and response are transmitted so
                # we count logon failures per response. In most cases the
                # response will be different for each request even if the
                # password is the same because the challenge changes. this
                # makes it fairly impossible to implement this feature for
                # MSCHAP requests. :(
                self.user.count_fail(self.response,
                                    access_group=self.access_group)
            elif self.auth_type == "ssh":
                # For SSH logins there may be an OTP from the second factor
                # token which could be used to count failed logins.
                self.user.count_fail(self.one_iter_hash,
                                    access_group=self.access_group)
            elif self.auth_type == "tiqr" and self.tiqr_pin:
                # The PIN asked after the phone answered, see
                # self.tiqr_pin.
                self.user.count_fail(self.one_iter_hash,
                                    access_group=self.access_group)
        # Log final failed message.
        failed_message = self.build_log_message()
        self.error_log_method(failed_message)

        # Audit logging.
        if self.audit_logger:
            audit_msg = f"{config.daemon_name}: {failed_message}"
            if self.session_logout:
                self.audit_logger.info(audit_msg)
            else:
                self.audit_logger.warning(audit_msg)

        # Authentication failed!!
        auth_response = {
                'status'        : False,
                'login_time'    : time.time(),
                }
        if self.realm_logout:
            auth_response['message'] = self.auth_message
        else:
            auth_response['message'] = "AUTH_FAILED"

        if self.auth_message == "AUTH_GROUP_DISABLED":
            auth_response['group_maintenance'] = True

        # For the portal, which asks for the OTP next. Nobody else: other
        # daemons hand this answer to their client as it is.
        if self.auth_message == "AUTH_OTP_PUSH" \
        and self.access_group == config.sso_access_group:
            auth_response['otp_push_id'] = self.sent_push_id

        # Finally return.
        return auth_response

        # This point should never be reached.
        msg, log_msg = _("WARNING: You may have hit a BUG of AuthHandler().authenticate(). Authentication failed.", log=True)
        self.logger.critical(log_msg)
        raise Exception(msg)

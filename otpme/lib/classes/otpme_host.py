# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time
import datetime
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
from otpme.lib import backend
from otpme.lib.pki import utils
from otpme.lib.classes.ca import Ca
from otpme.lib.audit import audit_log
from otpme.lib.changelog import object_changelog
from otpme.lib.pki.cert import SSLCert
from otpme.lib.locking import object_lock
from otpme.lib.otpme_acl import check_acls
from otpme.lib.otpme_acl import denied_msg
from otpme.lib.encoding.base import encode
from otpme.lib.encoding.base import decode
from otpme.lib.encryption.rsa import RSAKey
from otpme.lib.job.callback import JobCallback
from otpme.lib.typing import match_class_typing
from otpme.lib.classes.otpme_object import OTPmeClientObject
from otpme.lib.classes.otpme_object import run_pre_post_add_policies

from otpme.lib.classes.otpme_object import \
                        get_acls as _get_acls
from otpme.lib.classes.otpme_object import \
                        get_value_acls as _get_value_acls
from otpme.lib.classes.otpme_object import \
                        get_default_acls as _get_default_acls
from otpme.lib.classes.otpme_object import \
                        get_recursive_default_acls as _get_recursive_default_acls

from otpme.lib.exceptions import *

logger = config.logger

default_callback = config.get_callback()

read_acls = []

write_acls = [
                "join",
                "leave",
                "limit_logins",
                "unlimit_logins",
            ]

read_value_acls = {
                "view"      : [
                                "roles",
                                "tokens",
                                "key",
                                "cert",
                                "jotp",
                                "lotp",
                                "jotp_rejoin",
                                "policies",
                                "groups",
                                # No "inventory" here: who may read the
                                # packages and the hardware of a host is
                                # said by the allow_inventory config
                                # parameter, not by an ACL. A plain
                                # "view" covers every "view:<value>",
                                # and "view" is given out to have
                                # somebody read a status.
                                ],
            }

write_value_acls = {
                "add"       : [
                                "role",
                                "token",
                                "group",
                                ],
                "remove"    : [
                                "role",
                                "token",
                                "group",
                                ],
                "edit"      : [
                                "public_key",
                                ],
                "enable"    : [
                                "jotp",
                                "lotp",
                                "jotp_rejoin",
                                ],
                "disable"   : [
                                "jotp",
                                "lotp",
                                "jotp_rejoin",
                                 ],
                "renew"     : [ "cert" ],
                "revoke"    : [ "cert" ],
}

default_acls = []

recursive_default_acls = []

def get_acls(**kwargs):
    return _get_acls(read_acls, write_acls, **kwargs)

def get_value_acls(**kwargs):
    return _get_value_acls(read_value_acls, write_value_acls, **kwargs)

def get_default_acls(**kwargs):
    return _get_default_acls(default_acls, **kwargs)

def get_recursive_default_acls(**kwargs):
    return _get_recursive_default_acls(recursive_default_acls, **kwargs)

@match_class_typing
class OTPmeHost(OTPmeClientObject):
    """ Generic OTPme host object """
    def __init__(
        self,
        object_id: Union[oid.OTPmeOid,None]=None,
        name: Union[str,None]=None,
        path: Union[str,None]=None,
        unit: Union[str,None]=None,
        realm: Union[str,None]=None,
        site: Union[str,None]=None,
        **kwargs,
        ):
        # Call parent class init.
        super().__init__(object_id=object_id,
                                        realm=realm,
                                        site=site,
                                        unit=unit,
                                        name=name,
                                        path=path,
                                        **kwargs)
        # Set some default values.
        self.acl_inheritance_enabled = False
        # Host join status.
        self.joined = False
        self.jotp = None
        self.lotp = None
        self.jotp_enabled = True
        self.lotp_enabled = True
        self.allow_jotp_rejoin = False
        self.public_key = None
        self.join_date = None
        self.join_node = None
        self.join_node_cache = None
        self.join_token = None
        self.join_token_cache  = None
        self.private_key = None
        self.track_last_used = True
        self.dynamic_groups = []

    def _get_object_config(self, object_config: Union[dict,None]=None):
        """ Get object config dict """
        base_config = {
                        'PUBLIC_KEY'                : {
                                                        'var_name'  : 'public_key',
                                                        'type'      : str,
                                                        'required'  : False,
                                                        'encryption': config.disk_encryption,
                                                    },

                        'ROLES'                     : {
                                                        'var_name'  : 'roles',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'TOKENS'                    : {
                                                        'var_name'  : 'tokens',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'TOKEN_OPTIONS'             : {
                                                        'var_name'  : 'token_options',
                                                        'type'      : dict,
                                                        'required'  : False,
                                                    },

                        'TOKEN_LOGIN_INTERFACES'    : {
                                                        'var_name'  : 'token_login_interfaces',
                                                        'type'      : dict,
                                                        'required'  : False,
                                                    },

                        'DYNAMIC_GROUPS'            : {
                                                        'var_name'  : 'dynamic_groups',
                                                        'type'      : list,
                                                        'required'  : False,
                                                    },

                        'JOINED'                      : {
                                                        'var_name'  : 'joined',
                                                        'type'      : bool,
                                                        'required'  : False,
                                                    },

                        'JOTP'                      : {
                                                        'var_name'  : 'jotp',
                                                        'type'      : str,
                                                        'required'  : False,
                                                        'encryption': config.disk_encryption,
                                                    },

                        'LOTP'                      : {
                                                        'var_name'  : 'lotp',
                                                        'type'      : str,
                                                        'required'  : False,
                                                        'encryption': config.disk_encryption,
                                                    },

                        'JOTP_ENABLED'         : {
                                                        'var_name'  : 'jotp_enabled',
                                                        'type'      : bool,
                                                        'required'  : False,
                                                    },

                        'LOTP_ENABLED'         : {
                                                        'var_name'  : 'lotp_enabled',
                                                        'type'      : bool,
                                                        'required'  : False,
                                                    },

                        'ALLOW_JOTP_REJOIN'         : {
                                                        'var_name'  : 'allow_jotp_rejoin',
                                                        'type'      : bool,
                                                        'required'  : False,
                                                    },

                        'JOIN_DATE'                 : {
                                                        'var_name'  : 'join_date',
                                                        'type'      : float,
                                                        'required'  : False,
                                                    },
                        'JOIN_JODE'                 : {
                                                        'var_name'  : 'join_node',
                                                        'type'      : str,
                                                        'required'  : False,
                                                    },
                        'JOIN_JODE_CACHE'           : {
                                                        'var_name'  : 'join_node_cache',
                                                        'type'      : str,
                                                        'required'  : False,
                                                    },
                        'JOIN_TOKEN'                 : {
                                                        'var_name'  : 'join_token',
                                                        'type'      : str,
                                                        'required'  : False,
                                                    },
                        'JOIN_TOKEN_CACHE'          : {
                                                        'var_name'  : 'join_token_cache',
                                                        'type'      : str,
                                                        'required'  : False,
                                                    },
                        }

        _object_config = {}
        # Merge child config with base host config.
        for i in base_config:
            if i in object_config:
                conf = object_config[i]
                object_config.pop(i)
            else:
                conf = base_config[i]
                _object_config[i] = conf

        for i in object_config:
            _object_config[i] = object_config[i]

        return super()._get_object_config(object_config=_object_config)

    # The system the host runs is not here but in its inventory, with
    # its packages and its hardware: all three are what the host
    # reported about itself, and an inventory has to stand on its own
    # where it is reported to a site other than the one the host
    # belongs to. See host_inventory.py.

    @property
    def fqdn(self):
        """ Set instance variables. """
        site_part = ".".join(reversed(self.site.split(".")))
        fqdn = f"{self.name}.{site_part}.{self.realm}"
        return fqdn

    def set_variables(self):
        """ Set instance variables. """
        # Set OID.
        self.set_oid()

    def _set_name(self, name):
        """ Set object name. """
        # Make sure name is a string and lowercase.
        self.name = str(name).lower()

    @property
    def enabled(self):
        return self._enabled

    @enabled.setter
    def enabled(self, enabled: bool):
        self._enabled = enabled

    def get_dynamic_groups(self, include_roles: bool=False, **kwargs):
        """ Return list with all dynamic groups of this host.

        The dynamic groups of a host go to every login on it. Taking
        the groups of its roles along would hand them to users who are
        in none of those roles, so a host gives its own and nothing
        else.
        """
        return super().get_dynamic_groups(include_roles=include_roles, **kwargs)

    def get_sync_parameters(self, realm: str, site: str, peer_uuid: str):
        """ Get data to build sync list. """
        # Get peer.
        peer = backend.get_object(uuid=peer_uuid)
        if not peer:
            msg = _("Unknown peer: {peer_uuid}")
            msg = msg.format(peer_uuid=peer_uuid)
            raise UnknownObject(msg)
        # Objects not to sync.
        skip_admin = True
        include_templates = False
        skip_per_site_users = True
        skip_internal_users = True
        # Get sync object types.
        sync_object_types = config.get_sync_object_types(host_type=self.type)
        # Other sites should not sent us sites.
        own_host = backend.get_object(uuid=config.uuid)
        if peer.realm != own_host.realm or peer.site != own_host.site:
            # What another site keeps to itself. A client is
            # authenticated against by the nodes of its own site, so
            # holding one here means holding a copy nothing reads and
            # fetching it again whenever it changes.
            #
            # An access group is not such a thing, although it looks
            # like one: a node is asked for a JWT for a group of
            # another site and looks that group up by its own site name
            # (AuthP1.gen_jwt()), so the groups of every site have to
            # be here. Only a host gets by with the one group it reads,
            # see Host.get_sync_parameters().
            for x_type in ("site",
                        "data_revision",
                        "client"):
                try:
                    sync_object_types.remove(x_type)
                except ValueError:
                    pass
        valid_object_types = list(sync_object_types)
        result = backend.search(object_type="site",
                                realm=realm,
                                attribute="name",
                                value=site,
                                return_type="instance")
        if not result:
            msg = _("Unknown site: {site}")
            msg = msg.format(site=site)
            raise UnknownObject(msg)

        _site = result[0]

        if self.type == "node":
            if peer.type == "node":
                # Check if peer is node from ours site.
                if _site.uuid == self.site_uuid:
                    skip_admin = False
                    include_templates = True
                    skip_per_site_users = False
                    skip_internal_users = False
                else:
                    skip_admin = True
                    include_templates = False
                    skip_per_site_users = True
                    skip_internal_users = True
        if self.type == "host":
            # Check if peer is host from our site
            if peer.site_uuid == self.site_uuid:
                skip_admin = False
                include_templates = False
                skip_per_site_users = False
                skip_internal_users = True
            else:
                msg = "Host is from wrong site."
                raise OTPmeException(msg)
        skip_users = []
        if skip_per_site_users:
            skip_users += list(config.get_per_site_objects("user"))
        if skip_internal_users:
            skip_users += list(config.get_internal_objects("user"))
        skip_users = list(set(skip_users))

        # Build sync parameters.
        sync_params = {
                    'realm'                 : realm,
                    'site'                  : site,
                    'skip_list'             : [],
                    'skip_admin'            : skip_admin,
                    'skip_users'            : skip_users,
                    'include_uuids'         : [],
                    'object_types'          : sync_object_types,
                    'include_templates'     : include_templates,
                    'valid_object_types'    : valid_object_types,
                    }
        return sync_params

    def get_ssh_authorized_keys(
        self,
        user: Union[str,None]=None,
        verbose_level: int=0,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Get authorized keys from all valid SSH tokens. """
        from otpme.lib import ssh
        possible_tokens = {}
        if _caller == "API":
            authorized_keys = {}
        else:
            authorized_keys = []

        # Get user UUID if user is given.
        user_uuid = None
        if user:
            result = backend.search(object_type="user",
                                    attribute="name",
                                    value=user,
                                    return_type="uuid")
            if not result:
                msg = _("Unknown user: {user}")
                msg = msg.format(user=user)
                return callback.error(msg)
            user_uuid = result[0]

        token_types = config.get_ssh_token_types()
        valid_tokens = self.get_tokens(token_types=token_types,
                                    user_uuid=user_uuid,
                                    include_roles=True,
                                    include_options=True,
                                    return_type="uuid")
        # Get realm accessgroup.
        if not self.logins_limited:
            result = backend.search(object_type="accessgroup",
                                    attribute="name",
                                    value=config.realm_access_group,
                                    return_type="instance",
                                    realm=config.realm,
                                    site=self.site)
            if not result:
                msg = _("Unable to find realm accessgroup: {realm_access_group}")
                msg = msg.format(realm_access_group=config.realm_access_group)
                raise OTPmeException(msg)

            realm_access_group = result[0]
            ag_tokens = realm_access_group.get_tokens(token_types=token_types,
                                                        user_uuid=user_uuid,
                                                        include_roles=True,
                                                        include_options=True,
                                                        return_type="uuid")
            for token_uuid in ag_tokens:
                if token_uuid in valid_tokens:
                    continue
                valid_tokens[token_uuid] = ag_tokens[token_uuid]

        for token_uuid in valid_tokens:
            # Get token.
            token = backend.get_object(object_type="token",
                                        uuid=token_uuid)
            # A deleted token can stay referenced by a role, an access
            # group or the host itself until somebody runs
            # remove_orphans. One of those must not cost the host every
            # key it was going to get.
            if not token:
                log_msg = _("Ignoring orphan token: {token_uuid}", log=True)[1]
                log_msg = log_msg.format(token_uuid=token_uuid)
                logger.warning(log_msg)
                continue
            # Get user from token owner.
            user = backend.get_object(object_type="user",
                                    uuid=token.owner_uuid)
            if not user:
                continue
            try:
                token_options = valid_tokens[token.uuid]['token_options']
            except Exception:
                token_options = {}
            if user.uuid not in possible_tokens:
                possible_tokens[user.uuid] = {}
            entry = {token.uuid : [user, token, token_options]}
            possible_tokens[user.uuid].update(entry)

        if not possible_tokens:
            return callback.ok(authorized_keys)

        # Check all tokens.
        processed_tokens = []
        for user_name in possible_tokens:
            for token_uuid in possible_tokens[user_name]:
                user = possible_tokens[user_name][token_uuid][0]
                token = possible_tokens[user_name][token_uuid][1]
                try:
                    token_options = possible_tokens[user_name][token_uuid][2]
                except Exception:
                    token_options = {}

                # Check if token is authorized for SSH login to this host.
                try:
                    self.authorize_token(token, login_interface="ssh")
                except OTPmeException as e:
                    log_msg = _("Not adding unauthorized SSH token: {token}: {error}", log=True)[1]
                    log_msg = log_msg.format(token=token, error=e)
                    logger.debug(log_msg)
                    continue
                except Exception as e:
                    log_msg = _("Failed to authorize SSH token: {token}: {error}", log=True)[1]
                    log_msg = log_msg.format(token=token, error=e)
                    logger.debug(log_msg)
                    continue

                # Make sure we check destination token for linked tokens.
                verify_token = token
                if token.destination_token:
                    verify_token = token.dst_token
                    if not verify_token:
                        continue
                    # Skip disabled destination tokens.
                    if not verify_token.enabled:
                        continue

                # Skip non-SSH tokens.
                if verify_token.token_type not in token_types:
                    continue

                # Skip SSH token without public key.
                if not verify_token.ssh_public_key:
                    log_msg = _("Ignoring SSH token without public key: {token_path}", log=True)[1]
                    log_msg = log_msg.format(token_path=verify_token.rel_path)
                    logger.debug(log_msg)
                    continue

                entry = {
                        'user_uuid'         : user.uuid,
                        'token_path'        : token.rel_path,
                        'token_options'     : token_options,
                    }

                if token.uuid in processed_tokens:
                    continue
                processed_tokens.append(token.uuid)

                if _caller == "API":
                    authorized_keys[token.uuid] = entry
                else:
                    # The algo must be taken from the key (e.g. "ssh-dss",
                    # "ecdsa-sha2-nistp256"), it cannot be built from our short
                    # key type.
                    #
                    # The key comes from verify_token, as the checks above
                    # take it: a link token carries none of its own, it
                    # names the token that does. Asking the link token
                    # ended in an AttributeError.
                    try:
                        key_algo = ssh.get_ssh_key_algo(verify_token.ssh_public_key)
                    except OTPmeException as e:
                        log_msg = _("Ignoring SSH token with invalid public key: {token_path}: {error}", log=True)[1]
                        log_msg = log_msg.format(token_path=verify_token.rel_path,
                                                error=e)
                        logger.warning(log_msg)
                        continue
                    key_str = f"{key_algo} {verify_token.ssh_public_key}"
                    if token_options:
                        key_str = f"{token_options} {key_str}"
                    if not user_uuid:
                        key_str = f"{user.name} {key_str}"
                    authorized_keys.append(key_str)

        if _caller != "API":
            authorized_keys = "\n".join(authorized_keys)

        return callback.ok(authorized_keys)

    @check_acls(['enable:jotp'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable JOTP")
    def enable_jotp(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable JOTP usage. """
        if self.jotp_enabled:
            return callback.error(_("JOTP already enabled."))

        msg = _("Enable JOTP for {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_jotp",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.jotp_enabled = True
        # With a JOTP a join with -f takes the place of the joined
        # machine, see renew_jotp(). A running one gets none here.
        if self.joined and self.enabled:
            return self._cache(callback=callback)
        if not self.jotp:
            self.jotp = self.gen_jotp()
        msg = _("You can use the following JOTP to join the {host_type}: {jotp}")
        msg = msg.format(host_type=self.type, jotp=self.jotp)
        callback.send(msg)
        return self._cache(callback=callback)

    @check_acls(['disable:jotp'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable JOTP")
    def disable_jotp(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable JOTP usage. """
        if not self.jotp_enabled:
            return callback.error(_("JOTP already disabled."))

        msg = _("Disable JOTP for {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_jotp",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.jotp_enabled = False
        return self._cache(callback=callback)

    @check_acls(['enable:lotp'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable LOTP")
    def enable_lotp(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable LOTP usage. """
        if self.lotp_enabled:
            return callback.error(_("LOTP already enabled."))

        msg = _("Enable LOTP for {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_lotp",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.lotp_enabled = True
        if not self.lotp:
            self.lotp = self.gen_jotp()
        msg = _("You can use the following LOTP to make the {host_type} leave the realm: {lotp}")
        msg = msg.format(host_type=self.type, lotp=self.lotp)
        callback.send(msg)
        return self._cache(callback=callback)

    @check_acls(['disable:lotp'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable LOTP")
    def disable_lotp(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable LOTP usage. """
        if not self.lotp_enabled:
            return callback.error(_("LOTP already disabled."))

        msg = _("Disable LOTP for {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_lotp",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.lotp_enabled = False
        return self._cache(callback=callback)

    @check_acls(['enable:jotp_rejoin'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("enable JOTP rejoin")
    def enable_jotp_rejoin(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Enable JOTP rejoining. """
        if self.allow_jotp_rejoin:
            return callback.error(_("JOTP rejoin already enabled."))

        msg = _("Enable JOTP rejoin for {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("enable_jotp_rejoin",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.allow_jotp_rejoin = True
        # Leaving the realm makes the JOTP to rejoin with. A running
        # machine gets none here, see enable_jotp().
        if self.joined and self.enabled:
            return self._cache(callback=callback)
        if not self.jotp:
            self.jotp = self.gen_jotp()
        msg = _("You can use the following JOTP to (re-)join the {host_type}: {jotp}")
        msg = msg.format(host_type=self.type, jotp=self.jotp)
        callback.send(msg)
        return self._cache(callback=callback)

    @check_acls(['disable:jotp_rejoin'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("disable JOTP rejoin")
    def disable_jotp_rejoin(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Disable JOTP rejoining. """
        if not self.allow_jotp_rejoin:
            return callback.error(_("JOTP rejoin already disabled."))

        msg = _("Disable JOTP rejoin for {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("disable_jotp_rejoin",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.allow_jotp_rejoin = False
        # The JOTP was printed to whoever left the realm. Turning
        # rejoin off must take it from them; renew_jotp() makes a
        # new one for the admin.
        self.jotp = None
        return self._cache(callback=callback)

    @check_acls(['enable:jotp'])
    @object_lock()
    @backend.transaction
    @audit_log()
    @object_changelog("generate new JOTP")
    def renew_jotp(
        self,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Replace the JOTP, the old one stops working. """
        if not self.jotp_enabled:
            msg = _("JOTP disabled for {object_type} '{object_name}'. Use enable_jotp first.")
            msg = msg.format(object_type=self.type, object_name=self.name)
            return callback.error(msg)

        # With a JOTP a join with -f takes the place of the joined
        # machine and revokes its certificate. That is what a lost or
        # reinstalled machine needs, and it is disabled for that
        # first. A running one is not taken over by the way.
        if self.joined and self.enabled:
            msg = _("{object_type} '{object_name}' has joined the realm and is enabled. Disable it first.")
            msg = msg.format(object_type=self.type, object_name=self.name)
            return callback.error(msg)

        msg = _("Generate new JOTP for {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("gen_jotp",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        self.jotp = self.gen_jotp()
        msg = _("You can use the following JOTP to join the {host_type}: {jotp}")
        msg = msg.format(host_type=self.type, jotp=self.jotp)
        callback.send(msg)
        return self._cache(callback=callback)

    def get_public_key(self, _caller: str="API",
        callback: JobCallback=default_callback, **kwargs):
        """ The public key this host was joined with.

        Public, and needed by anybody who has to tell this host from
        another one: a remote access session begins with the host
        vouching for its SSH host key, and what the other end holds
        that against is this.
        """
        public_key = self.public_key
        if not public_key:
            msg = _("Host has no public key.")
            return callback.error(msg)
        return callback.ok(public_key)

    @check_acls(['edit:public_key'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("change public key")
    def change_public_key(
        self,
        public_key: Union[str,None]=None,
        force: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Change host public key. """
        msg = _("Change public key of {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("change_public_key",
                                callback=callback,
                                _caller=_caller)
            except Exception:
                return callback.error()

        # Check if we got SSH public key as argument.
        if public_key is None:
            public_key = callback.ask("Please enter/paste public key: ")
        if public_key:
            self.set_public_key(public_key)
            try:
                self._load_public_key()
            except Exception as e:
                msg = _("Failed to load public key: {error}")
                msg = msg.format(error=e)
                return callback.error(msg)
        else:
            self.set_public_key(None)

        return self._cache(callback=callback)

    @check_acls(['revoke:cert'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("revoke certificate")
    def revoke_cert(
        self,
        force: bool=False,
        run_policies: bool=True,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Revoke our certificate.

        Callers that revoke as part of another operation (renew, leave,
        delete) must pass force=True: they either asked already or run
        without a callback the user could answer on.
        """
        if self.cert is None:
            return callback.error("Host does not have a certificate.")
        msg = _("Without its certificate the {object_type} cannot connect to the realm until it is joined again. Revoke certificate of {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("revoke_cert",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()
        issuer = utils.get_issuer(self.cert)
        try:
            ca = Ca(path=issuer)
        except Exception as e:
            msg = _("Unable to load issuer CA: {issuer}")
            msg = msg.format(issuer=issuer)
            return callback.error(msg)
        if not ca.exists():
            msg = _("Unknown issuer CA: {issuer}")
            msg = msg.format(issuer=issuer)
            return callback.error(msg)

        # Try to revoke our certificate.
        try:
            ca.revoke_cert(cert=self.cert,
                            force=True,
                            verify_acls=False,
                            _caller=_caller,
                            callback=callback)
        except CertAlreadyRevoked as e:
            if _caller == "API":
                raise
            else:
                return callback.error(str(e))
        except Exception as e:
            config.raise_exception()
            msg = _("Unable to revoke certificate: {error}")
            msg = msg.format(error=e)
            return callback.error(msg)

        self.cert = None

        # A certificate a renewal by hostd left pending (host_cert_renew.py)
        # goes with it. renew_cert() sets the new one after this.
        if getattr(self, "pending_cert", None):
            pending_cert = self.pending_cert
            self.pending_cert = None
            self.revoke_issued_cert(pending_cert, callback=callback)

        return self._cache(callback=callback)

    @check_acls(['renew:cert'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("renew certificate")
    def renew_cert(
        self,
        cert_req: str,
        cert_valid: Union[int,None]=None,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Renew our certificate. """
        # Make sure we got a CSR with the correct FQDN.
        try:
            utils.verify_cn(self.fqdn, csr=cert_req)
        except Exception as e:
            config.raise_exception()
            msg, log_msg = _("Certificate request error: {error}", log=True)
            msg = msg.format(error=e)
            log_msg = log_msg.format(error=e)
            logger.warning(log_msg)
            return callback.error(msg)

        msg = _("Renew certificate of {object_type} '{object_name}'?: ")
        msg = msg.format(object_type=self.type, object_name=self.name)
        if not self.ask_change_confirmation(msg, force=force, callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("renew_cert",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        if cert_valid is None:
            cert_valid = self.get_cert_validity()

        # Load site CA.
        site = backend.get_object(object_type="site", uuid=config.site_uuid)
        site_ca = backend.get_object(object_type="ca", uuid=site.ca)
        if not site_ca:
            msg = _("Problem loading site CA '{site_ca_path}'.")
            msg = msg.format(site_ca_path=config.site_ca_path)
            return callback.error(msg)

        msg, log_msg = _("Generating new certificate...", log=True)
        logger.debug(log_msg)
        if verbose_level > 0:
            callback.send(msg)
            # Wait a moment before starting CPU intensive job to prevent delay
            # when transmitting above message to user.
            time.sleep(0.01)

        # Try to renew our cert.
        try:
            cert, \
            key = site_ca.create_host_cert(cn=self.fqdn,
                                        host_type=self.type,
                                        valid=cert_valid,
                                        cert_req=cert_req,
                                        verify_acls=False,
                                        callback=callback,
                                        _caller=_caller)
        except Exception as e:
            config.raise_exception()
            msg = _("Unable to create new certificate: {error}")
            msg = msg.format(error=e)
            return callback.error(msg)

        # Revoke old cert. Renewing is what the caller asked for, so do
        # not ask again for the revocation it implies.
        if self.cert:
            try:
                self.revoke_cert(force=True,
                                verify_acls=False,
                                callback=callback,
                                _caller=_caller)
            except CertAlreadyRevoked:
                pass
            except Exception as e:
                config.raise_exception()
                msg = str(e)
                return callback.error(msg)

        # Set new cert.
        self.cert = cert

        # A renewal by hostd that was under way is overtaken by this one.
        # Its certificate is revoked, and the host throws its copy away
        # when the node says it does not know it (host_cert_renew.py).
        if getattr(self, "pending_cert", None):
            pending_cert = self.pending_cert
            self.pending_cert = None
            self.revoke_issued_cert(pending_cert, callback=callback)

        self._cache(callback=callback)

        if _caller == "CLIENT":
            return callback.ok()

        return key, cert

    def get_cert_validity(self):
        """ How many days a new certificate of this host or node is good.

        For a host host_cert_valid, where it is set. Not for a node: the
        parameter is not one of a node, and a value on the site is meant
        for the hosts. """
        if self.type == "node":
            return config.default_node_validity
        cert_valid = self.get_config_parameter("host_cert_valid",
                                                apply_getter=False)
        if cert_valid is None:
            return config.default_host_validity
        return max(1, int(cert_valid) // 86400)

    def revoke_issued_cert(
        self,
        cert: str,
        callback: JobCallback=default_callback,
        ):
        """ Revoke a certificate of this host with the CA that issued it.

        For certificates the host does not hold (any more): the old one
        after a renewal, a pending one nobody wants. revoke_cert() is for
        the one it holds. Returns False where it did not work, the caller
        goes on: the certificate runs out by itself. """
        try:
            issuer = utils.get_issuer(cert)
            ca = Ca(path=issuer)
            if not ca.exists():
                return False
            ca.revoke_cert(cert=cert,
                            force=True,
                            verify_acls=False,
                            callback=callback)
        except CertAlreadyRevoked:
            return True
        except Exception as e:
            config.raise_exception()
            log_msg = _("Unable to revoke certificate: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            logger.warning(log_msg)
            return False
        return True

    def gen_jotp(self):
        """ Gen realm join/leave OTP. """
        if self.type == "host":
            jotp_len = config.host_jotp_len
        if self.type == "node":
            jotp_len = config.node_jotp_len
        jotp = stuff.gen_secret(jotp_len)
        return jotp

    def set_public_key(self, public_key: Union[str,None]):
        """ Set the public key, and put it into the index.

        See host_key_pins.py. Every place that sets the public key does
        it here, or the index says another key than the host has.
        """
        self.public_key = public_key
        self.del_index("public_key")
        if public_key:
            self.add_index("public_key", public_key)

    def upgrade_to_2(self, object_config):
        """ Version 2: the public key is in the index.

        Into the INDEX of the config, and not by a write: the sync
        writes the config it brought up as it is. The version is what
        makes "otpme-site upgrade" write every host and node once.
        """
        self.set_config_index(object_config, "public_key", "PUBLIC_KEY")

    def downgrade_to_1(self, object_config):
        """ A peer of version 1 does not know the index attribute. """
        try:
            index = object_config['INDEX']
        except KeyError:
            return
        if not index or "public_key" not in index:
            return
        index = dict(index)
        index.pop("public_key")
        object_config['INDEX'] = index

    def upgrade_to_3(self, object_config):
        """ Version 3: the info has purposes, see upgrade_info_config(). """
        self.upgrade_info_config(object_config)

    def downgrade_to_2(self, object_config):
        """ A peer of version 2 knows no purposes of the info. """
        self.downgrade_info_config(object_config)

    @object_lock(full_lock=True)
    @backend.transaction
    def gen_auth_key(self, callback: JobCallback=default_callback, **kwargs):
        """ Generate host auth key pair. """
        _host_key = RSAKey(bits=config.default_host_auth_key_len)
        self.set_public_key(_host_key.public_key_base64)
        private_key = _host_key.private_key_base64
        self._cache(callback=callback)
        return private_key

    def load_auth_key(self, private: bool=False):
        """ Load host auth key. """
        if private:
            msg = _("Unable to load {host_type} auth key: This is not {host_type} {fqdn}")
            msg = msg.format(host_type=self.type, fqdn=self.fqdn)
            if self.name != config.host_data['name']:
                raise OTPmeException(msg)
            if self.realm != config.host_data['realm']:
                raise OTPmeException(msg)
            if self.site != config.host_data['site']:
                raise OTPmeException(msg)
        key_type = "public"
        if private:
            key_type = "private"
        msg, log_msg = _("Loading {host_type} {key_type} auth key.", log=True)
        msg = msg.format(host_type=self.type, key_type=key_type)
        log_msg = log_msg.format(host_type=self.type, key_type=key_type)
        if config.debug_level("host_auth") > 0:
            logger.debug(log_msg)
        try:
            if private:
                auth_key = config.host_data['auth_key']
            else:
                auth_key = self.public_key
            auth_key = RSAKey(key=auth_key)
        except Exception as e:
            msg = _("Failed to load {host_type} auth key.")
            msg = msg.format(host_type=self.type)
            raise OTPmeException(msg) from e
        return auth_key

    def gen_challenge(self):
        """ Generate host authentication challenge. """
        if config.debug_level("host_auth") > 0:
            log_msg = _("Generating {type} auth challenge.", log=True)[1]
            log_msg = log_msg.format(type=self.type)
            logger.debug(log_msg)
        epoch_time = str(int(time.time()))
        nonce = stuff.gen_secret(len=32)
        challenge = f"{epoch_time}:{nonce}"
        return challenge

    def sign_challenge(self, challenge: str):
        """ Sign authentication challenge. """
        auth_key = self.load_auth_key(private=True)
        if config.debug_level("host_auth") > 0:
            log_msg = _("Signing {type} auth challenge.", log=True)[1]
            log_msg = log_msg.format(type=self.type)
            logger.debug(log_msg)
        response = auth_key.sign(challenge)
        response = encode(response, "hex")
        return response

    def verify_challenge(self, challenge: str, response: str):
        """ Verify authentication challenge/response. """
        auth_key = self.load_auth_key()
        response = decode(response, "hex")
        if config.debug_level("host_auth") > 0:
            log_msg = _("Verifying {type} auth challenge.", log=True)[1]
            log_msg = log_msg.format(type=self.type)
            logger.debug(log_msg)
        # Verify challenge/response.
        if auth_key.verify(response, challenge):
            epoch_time = int(time.time())
            challenge_time = int(challenge.split(":")[0])
            challenge_age = epoch_time - challenge_time
            # FIXME: Make max challenge age an option!!!?
            max_callenge_age = 5
            if challenge_age <= max_callenge_age:
                return True
            log_msg = _("Challenge too old: {fqdn} ({challenge_age}s)", log=True)[1]
            log_msg = log_msg.format(fqdn=self.fqdn, challenge_age=challenge_age)
            logger.warning(log_msg)
            return False
        log_msg = _("Challenge verification failed: {fqdn}", log=True)[1]
        log_msg = log_msg.format(fqdn=self.fqdn)
        logger.warning(log_msg)
        return False

    @check_acls(['join'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("join realm")
    def join_realm(self,
        finish: bool=False,
        cert: Union[str,None]=None,
        cert_req: Union[str,None]=None,
        public_key: Union[str,None]=None,
        cert_valid: Union[int,None]=None,
        run_policies: bool=True,
        verbose_level: int=0,
        _caller: str="API",
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        """ Make host join the realm (e.g. create certs, gen LOTP etc.). """
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("join",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # Add cert if we got one.
        if cert:
            # Load cert.
            _cert = SSLCert(cert=cert)
            # Check CN.
            cert_cn = _cert.get_cn()
            if cert_cn != self.fqdn:
                msg, log_msg = _("Certificate error: CN does not match FQDN: {fqdn}: {cert_cn}", log=True)
                msg = msg.format(fqdn=self.fqdn, cert_cn=cert_cn)
                log_msg = log_msg.format(fqdn=self.fqdn, cert_cn=cert_cn)
                logger.warning(log_msg)
                return callback.error(msg)
            # Check if its a revoked cert.
            issuer_cn = _cert.get_issuer()
            issuer_ca = Ca(path=issuer_cn)
            if not issuer_ca.exists():
                msg = _("Certificate issued by unknown CA: {issuer_cn}: {cert_cn}")
                msg = msg.format(issuer_cn=issuer_cn, cert_cn=cert_cn)
                raise CertVerifyFailed(msg)

            cert_serial = _cert.get_serial()
            if utils.check_crl(issuer_ca.crl, cert_serial):
                msg = _("Certificate revoked by CA: {issuer_cn}: {cert_cn}: {cert_serial}")
                msg = msg.format(issuer_cn=issuer_cn, cert_cn=cert_cn, cert_serial=cert_serial)
                raise CertVerifyFailed(msg)

            # Set cert.
            self.cert = cert

        # Create new host cert if needed.
        if cert_req:
            try:
                host_key, \
                host_cert = self.renew_cert(cert_req=cert_req,
                                            cert_valid=cert_valid,
                                            force=True,
                                            verify_acls=False,
                                            callback=callback)
            except Exception as e:
                config.raise_exception()
                msg = str(e)
                return callback.error(msg)

        self.join_date = time.time()
        self.join_node = config.uuid
        join_node = backend.get_object(uuid=config.uuid)
        self.join_node_cache = join_node.oid.read_oid
        if config.auth_token:
            self.join_token = config.auth_token.uuid
            self.join_token_cache = config.auth_token.oid.read_oid

        if finish:
            # Set host join status.
            self.joined = True
            # Remove JOTP from host.
            self.jotp = None
            # Add LOTP to host.
            self.lotp = self.gen_jotp()
            # Set hosts public key.
            if public_key:
                self.set_public_key(public_key)
            # Write changes.
            return self._write(callback=callback)

        # Add JOTP to host.
        if not self.jotp:
            self.jotp = self.gen_jotp()

        # Write changes.
        return self._write(callback=callback)

    @check_acls(['leave'])
    @object_lock(full_lock=True)
    @backend.transaction
    @audit_log()
    @object_changelog("leave realm")
    def leave_realm(
        self,
        keep_cert: bool=False,
        keep_auth_key: bool=False,
        run_policies: bool=True,
        callback: JobCallback=default_callback,
        verbose_level: int=0,
        _caller: str="API",
        **kwargs,
        ):
        """ Make host leave the realm (e.g. revoke certs, gen JOTP etc.). """
        if run_policies:
            try:
                self.run_policies("modify",
                                callback=callback,
                                _caller=_caller)
                self.run_policies("leave",
                                callback=callback,
                                _caller=_caller)
            except Exception as e:
                return callback.error()

        # Revoke host cert. Leaving the realm is the confirmed action.
        if not keep_cert and self.cert:
            try:
                self.revoke_cert(force=True,
                                verify_acls=False,
                                callback=callback)
            except CertAlreadyRevoked:
                pass
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        # Add new JOTP to host.
        self.jotp = self.gen_jotp()
        # Set host join status.
        self.joined = False
        # Remove LOTP.
        self.lotp = None
        # Remove host public key.
        self.set_public_key(None)

        return self._write(callback=callback)

    def check_fqdn(self):
        """ Make sure FQDN is not used by site. """
        site = backend.get_object(uuid=self.site_uuid)
        if self.fqdn == site.auth_fqdn:
            msg = _("Host conflicts with site auth FQDN.")
            raise OTPmeException(msg)
        if self.fqdn == site.mgmt_fqdn:
            msg = _("Host conflicts with site mgmt FQDN.")
            raise OTPmeException(msg)
        if self.fqdn == site.sso_fqdn:
            msg = _("Host conflicts with site SSO FQDN.")
            raise OTPmeException(msg)

    @object_lock(full_lock=True)
    @backend.transaction
    @run_pre_post_add_policies()
    def add(
        self,
        gen_jotp: bool=True,
        cert_req: Union[str,None]=None,
        cert_valid: Union[int,None]=None,
        public_key: Union[str,None]=None,
        enabled: bool=False,
        template_name: Union[str,None]=None,
        no_template: bool=False,
        force: bool=False,
        callback: JobCallback=default_callback,
        verbose_level: int=0,
        **kwargs,
        ):
        """ Add a host.

        We take force as a parameter to prevent it from ending up in kwargs.
        The methods we call while adding the host get force=True explicitly
        and would else get it twice.
        """
        # Check FQDN.
        try:
            self.check_fqdn()
        except Exception as e:
            msg = _("Invalid FQDN: {fqdn}: {e}")
            msg = msg.format(fqdn=self.fqdn, e=e)
            return callback.error(msg)

        # A template the caller names needs "use" on it. The one of the
        # objecttemplates policy does not: who set it there had to have
        # it, see ObjecttemplatesPolicy.check_permissions().
        check_template_use = template_name is not None

        # Get template set by policy (objecttemplates). With no_template
        # run_pre_post_add_policies() kept the policy from setting one.
        if no_template:
            if template_name:
                msg = _("Use either --template or --no-template.")
                return callback.error(msg)
        elif template_name is None:
            template_name = self.template_name

        template = None
        if template_name:
            template = backend.get_object(object_type=self.type,
                                        realm=self.realm,
                                        site=self.site,
                                        name=template_name)
            if not template:
                msg = _("Unknown template: {template_name}")
                msg = msg.format(template_name=template_name)
                return callback.error(msg)
            if kwargs.get('verify_acls', True) and check_template_use:
                if not template.verify_acl("use"):
                    msg = denied_msg(template, "use")
                    return callback.error(msg, exception=PermissionDenied)

        # Run parent class stuff e.g. verify ACLs.
        result = self._prepare_add(check_exists=False,
                                    template=template,
                                    callback=callback,
                                    **kwargs)
        if result is False:
            return callback.error()

        # Check if host/node with our name exists. In the whole realm:
        # a host is given by its name alone (get_host_uuid()), so the
        # name has to be unique in it, not only in our site.
        result = []
        for x in ['host', 'node']:
            result += backend.search(attribute="name",
                                    value=self.name,
                                    object_type=x,
                                    return_type="oid",
                                    realm=self.realm)
        if result:
            for object_id in result:
                object_type = object_id.object_type
                if object_type in [ 'node', 'host' ]:
                    msg = _("{object_type} already exists: {object_id}")
                    msg = msg.format(object_type=object_type, object_id=object_id)
                    return callback.error(msg)
        # Set host auth key.
        self.set_public_key(public_key)

        # Gen JOTP.
        if gen_jotp:
            self.jotp = self.gen_jotp()
            msg = _("You can use the following JOTP to join the {host_type}: {jotp}")
            msg = msg.format(host_type=self.type, jotp=self.jotp)
            callback.send(msg)

        # Set FQDN etc.
        self.set_variables()

        # Create host cert.
        if cert_req:
            self.renew_cert(cert_req=cert_req,
                            valid=cert_valid,
                            force=True,
                            verify_acls=False,
                            callback=callback)

        # Add join/leave ACLs to the user that creates this host.
        if config.auth_token:
            if not config.auth_token.is_admin():
                if not self.add_acl(acls=["join", "leave"],
                                    owner_uuid=config.auth_token.uuid,
                                    force=True, verify_acls=False,
                                    apply_default_acls=False,
                                    callback=callback, **kwargs):
                    msg = _("Unable to add ACLs 'join' and 'leave' to new {host_type}.")
                    msg = msg.format(host_type=self.type)
                    callback.send(msg)

        # Add object using parent class.
        return super().add(enabled=enabled,
                                template=template,
                                verbose_level=verbose_level,
                                callback=callback, **kwargs)

    def remove_references(self, callback: JobCallback=default_callback):
        """ Take this object out of what refers to it, on its delete.

        Called by delete() once it is allowed and confirmed. Nothing to
        do here; a child class adds what it has.
        """
        return

    @object_lock(full_lock=True)
    @backend.transaction
    def delete(
        self,
        force: bool=False,
        run_policies: bool=True,
        verify_acls: bool=True,
        add_to_trash: bool=True,
        verbose_level: int=0,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Delete host. """
        if not self.exists():
            return callback.error("Host does not exist.")

        if self.uuid == config.uuid and not force:
            return callback.error("Cannot delete ourselves.")

        # Get parent object to check ACLs.
        parent_object = self.get_parent_object()
        if verify_acls:
            if not self.verify_acl("delete:object"):
                del_acl = f"delete:{self.type}"
                if not parent_object.verify_acl(del_acl):
                    msg = denied_msg(self, "delete:object",
                                    others=[(parent_object, del_acl)])
                    return callback.error(msg, exception=PermissionDenied)

        exception = None
        if not force:
            exception = self.get_passwords_notice()
        if not self.ask_delete_confirmation(force=force,
                                            exception=exception,
                                            callback=callback):
            return callback.abort()

        if run_policies:
            try:
                self.run_policies("delete", callback=callback, _caller=_caller)
            except Exception as e:
                return callback.error()

        if config.get_master_node() == self.name:
            msg = "Cannot delete master node."
            return callback.error(msg)

        # Not before here: the delete is allowed, confirmed and will
        # happen. Done first, it stayed done when the delete did not.
        self.remove_references(callback=callback)

        # Revoke host cert. The delete is already confirmed.
        if self.cert:
            try:
                self.revoke_cert(force=True,
                                verify_acls=False,
                                callback=callback)
            except CertAlreadyRevoked:
                pass
            except Exception as e:
                msg = str(e)
                return callback.error(msg)

        # Remove sessions of this host/node.
        result = backend.search(object_type="session",
                                attribute="client",
                                value=self.name,
                                return_type="instance")
        for session in result:
            session.delete(callback=callback, force=True)

        # Delete object using parent class.
        return super().delete(verbose_level=verbose_level,
                                    force=force,
                                    add_to_trash=add_to_trash,
                                    callback=callback)

    def remove_orphans(
        self,
        force: bool=False,
        run_policies: bool=True,
        verbose_level: int=0,
        recursive: bool=False,
        extra_ref_lists: Union[list,None]=None,
        callback: JobCallback=default_callback,
        _caller: str="API",
        **kwargs,
        ):
        """ Remove orphan UUIDs.

        Every list a host or a node holds by UUID, not just its tokens:
        a role that is gone stays in the roles list otherwise, and
        authorize_token() keeps walking it at every login. Child classes
        add what only they have through <extra_ref_lists>.

        The login interfaces go with the token, like its SSH options:
        they live in a dict keyed by the token UUID, so an entry whose
        token is gone is read by nobody and removed by nothing.

        The join node and the join token stay as they are. Both keep a
        cache of what they pointed at (JOIN_NODE_CACHE,
        JOIN_TOKEN_CACHE) so that they can still be shown after the
        object is gone: they are a record of what happened, not a
        permission.
        """
        ref_lists = [
                ('tokens', 'token', ['token_options',
                                    'token_login_interfaces']),
                ('roles', 'role', None),
                ]
        ref_lists += extra_ref_lists or []
        return super().remove_orphans(force=force,
                                    run_policies=run_policies,
                                    verbose_level=verbose_level,
                                    recursive=recursive,
                                    extra_ref_lists=ref_lists,
                                    callback=callback,
                                    _caller=_caller,
                                    **kwargs)

    def show_config(
        self,
        config_lines: Union[List,None]=None,
        callback: JobCallback=default_callback,
        **kwargs,
        ):
        if config_lines is None:
            config_lines = []
        lines = []
        lines += config_lines
        join_date = None
        if self.join_date:
            join_date = datetime.datetime.fromtimestamp(self.join_date)
        lines.append(f'JOIN_DATE="{join_date}"')
        join_node = None
        if self.join_node:
            join_node = backend.get_object(uuid=self.join_node)
            if not join_node:
                join_node = self.join_node_cache
        lines.append(f'JOIN_NODE="{join_node}"')
        join_token = None
        if self.join_token:
            join_token = backend.get_object(uuid=self.join_token)
            if not join_token:
                join_token = self.join_token_cache
        lines.append(f'JOIN_TOKEN="{join_token}"')
        # The system, the packages and when the host last reported are
        # all in its inventory. Which site keeps that is the host's to
        # say (inventory_site), so it is looked for here and left empty
        # where it is kept elsewhere -- the same answer as for a host
        # that has not reported yet.
        os_name = ""
        os_version = ""
        kernel = ""
        reboot_required = ""
        otpme_version = ""
        packages = ""
        last_inventory_update = ""
        # When the host certificate became valid and when it runs out,
        # as the host reported them with its inventory.
        cert_valid_from = ""
        cert_valid_until = ""
        if self.realm == config.realm:
            from otpme.lib.classes.data_objects.host_inventory import get_host_inventory
            inventory = get_host_inventory(self.uuid)
            if inventory:
                os_name = inventory.os or ""
                os_version = inventory.os_version or ""
                kernel = inventory.kernel or ""
                # A no is an answer, empty is a host that has not said.
                if inventory.reboot_required is not None:
                    reboot_required = "yes" if inventory.reboot_required else "no"
                otpme_version = inventory.otpme_version or ""
                packages = len(inventory.packages)
                if inventory.last_inventory_update:
                    last_inventory_update = datetime.datetime.fromtimestamp(inventory.last_inventory_update)
                if inventory.cert_valid_from is not None:
                    cert_valid_from = datetime.datetime.fromtimestamp(inventory.cert_valid_from)
                if inventory.cert_valid_until is not None:
                    cert_valid_until = datetime.datetime.fromtimestamp(inventory.cert_valid_until)
        lines.append(f'OS="{os_name}"')
        lines.append(f'OS_VERSION="{os_version}"')
        lines.append(f'KERNEL="{kernel}"')
        lines.append(f'REBOOT_REQUIRED="{reboot_required}"')
        lines.append(f'OTPME_VERSION="{otpme_version}"')
        lines.append(f'PACKAGES="{packages}"')
        lines.append(f'CERT_VALID_FROM="{cert_valid_from}"')
        lines.append(f'CERT_VALID_UNTIL="{cert_valid_until}"')
        lines.append(f'LAST_INVENTORY_UPDATE="{last_inventory_update}"')
        # The software bundles that name the host, see swbundle.py. Only
        # hosts are added to bundles, nodes are not.
        if self.type == "host":
            from otpme.lib.classes.swbundle import get_member_bundle_names
            sw_bundles = ",".join(get_member_bundle_names("host", self.uuid))
            lines.append(f'SW_BUNDLES="{sw_bundles}"')
        return super().show_config(config_lines=lines,
                                    callback=callback, **kwargs)

    def show(self, **kwargs):
        """ Show host details. """
        #if not self.verify_acl("view_public:object"):
        #    msg = ("Permission denied.")
        #    return callback.error(msg, exception=PermissionDenied)
        return self.show_config(**kwargs)

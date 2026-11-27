# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import hmac

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import json
from otpme.lib import cache
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib.otpme_acl import denied_msg
from otpme.lib import backend
from otpme.lib import connections
from otpme.lib import multiprocessing

from otpme.lib.classes.host import Host
from otpme.lib.classes.node import Node
from otpme.lib.protocols import status_codes
from otpme.lib.job.callback import JobCallback
from otpme.lib.protocols.otpme_server import OTPmeServer1
#from otpme.lib.daemon.clusterd import cluster_daemon_reload

from otpme.lib.exceptions import *

REGISTER_BEFORE = []
REGISTER_AFTER = ['otpme.lib.protocols.otpme_server']
PROTOCOL_VERSION = "OTPme-join-1.0"

def register():
    config.register_otpme_protocol("joind", PROTOCOL_VERSION, server=True)

class OTPmeJoinP1(OTPmeServer1):
    """ Class that implements join server for protocol OTPme-join-1.0 """
    def __init__(self, **kwargs):
        # Our name.
        self.name = "joind"
        # The protocol we support.
        self.protocol = PROTOCOL_VERSION
        # We may need an authenticated user if no JOTP was given.
        self.require_auth = "user"
        self.require_preauth = True
        # No node/host exists on join.
        self.require_host = False
        # The joining node does not have our site cert that is needed to
        # negotiate the a session key.
        self.encrypt_session = False
        # The accessgroup we authenticate users against.
        self.access_group = config.join_access_group
        # Who may join or leave is said by the ACLs of the access group.
        # The login limits of the host are about who may log in on it: a
        # user who joined a host, which then limits its logins, could not
        # make it leave again.
        self.check_host_logins = False
        # Indicates parent class to require a client certificate.
        self.require_client_cert = False
        # Host types we support.
        self.supported_host_types = [ 'node', 'host' ]
        # Cannot verify not existing host on join.
        self.verify_host = False
        # The site object of the current request.
        self.request_site = None
        # The object config versions the code of the host reads, as the
        # join request says them.
        self.peer_config_versions = {}
        # Join requests require master node.
        self.require_master_node = True
        # JOTP/LOTP to use for decryption.
        self.session_otp = None
        # OTP type in use.
        self.session_otp_type = None
        # The host the JOTP/LOTP is of. The key proves nothing for
        # any other host.
        self.session_otp_host_uuid = None
        # Encryption of the response: that of the request.
        self.response_enc_mod = None
        self.response_enc_key = None
        # Indicates master node join.
        self.master_node_join = False
        # UUID of the host that was master-node-joined in this session. Used
        # to bind the follow-up add_site_cert/add_ca_crl commands to that
        # exact host so they cannot target an arbitrary foreign site.
        self.master_node_join_host_uuid = None
        # Set when the master node join was finished. Only then the
        # site certificate and CRL are taken.
        self.master_node_join_finished = False
        # Finish OTP: handed out by the first join request of this
        # connection, taken once by the final one, for the same host.
        self.fotp = None
        self.fotp_host_uuid = None
        # Join/Leave job UUID.
        self.job_uuid = None
        self.callback = None
        # Call parent class init.
        OTPmeServer1.__init__(self, **kwargs)

    def _pre_init(self, *args, **kwargs):
        """ Init protocol handler. """
        # Our PID.
        self.pid = os.getpid()
        # Do atfork stuff.
        multiprocessing.atfork(quiet=True)

    def encode_response(self, data):
        """ Encode response, encrypted with the key of the request. """
        return json.encode(data,
                        encoding="base64",
                        encryption=self.response_enc_mod,
                        enc_key=self.response_enc_key)

    def get_host(self, host_name):
        """ Get host object. """
        # Search for existing hosts. In the whole realm: host and node
        # names are unique in it (see OTPmeHost.add()).
        hosts = backend.search(object_type="host",
                                attribute="name",
                                value=host_name,
                                realm=config.realm,
                                return_type="instance")
        # Search for existing nodes.
        nodes = backend.search(object_type="node",
                                attribute="name",
                                value=host_name,
                                realm=config.realm,
                                return_type="instance")
        result = hosts + nodes

        host = None
        found_hosts = {}
        for x in result:
            if x.type in [ "host", "node" ]:
                found_hosts[x.oid.full_oid] = x

        if len(found_hosts) > 1:
            msg = _("Uuuh, more than one host with this name exists: {hosts}")
            msg = msg.format(hosts=', '.join(found_hosts))
            raise OTPmeException(msg)

        if len(found_hosts) == 1:
            host = list(found_hosts.values())[0]

        return host

    def join_realm(self, site, host_type, host_name,
        host_unit, host, callback, force=False):
        """ Try to join given host to realm. """
        log_msg = _("Trying to join {host_type}: {host_name}", log=True)[1]
        log_msg = log_msg.format(host_type=host_type, host_name=host_name)
        self.logger.debug(log_msg)
        # If the user is authenticated (not used an JOTP) and the host already
        # exists we have to verify ACLs when calling join_realm().
        if self.authenticated and host:
            verify_acls = True
        else:
            verify_acls = False

        # Try to add host if it does not exist.
        if not host:
            if host_type == "host":
                host_class = Host
            if host_type == "node":
                host_class = Node
            log_msg = _("Adding {host_type}: {host_name}", log=True)[1]
            log_msg = log_msg.format(host_type=host_type, host_name=host_name)
            self.logger.debug(log_msg)
            host = host_class(name=host_name,
                            unit=host_unit,
                            site=site.name,
                            realm=config.realm)
            try:
                host.add(gen_jotp=True,
                        callback=callback)
            except Exception as e:
                message, log_msg = _("Error adding {host_type}: {error}", log=True)
                message = message.format(host_type=host_type, error=e)
                log_msg = log_msg.format(host_type=host_type, error=e)
                self.logger.debug(log_msg)
                status = False
                config.raise_exception()
                return self.build_response(status, message)

        # Write changed objects.
        cache.flush()

        # For master node join requests we have to check some things.
        if host_type == "node":
            if host.site_uuid != config.site_uuid:
                s = backend.get_object(object_type="site", uuid=host.site_uuid)
                if not s:
                    message = _("Unknown site: {site_uuid}")
                    message = message.format(site_uuid=host.site_uuid)
                    status = False
                    return self.build_response(status, message)

                # The site must be disabled for master node join.
                if s.enabled:
                    message = _("Cannot do master node join for enabled site: {site_name}")
                    message = message.format(site_name=s.name)
                    status = False
                    return self.build_response(status, message)

                # Check if the joining host is a node.
                if host.type != "node":
                    message = _("Wrong host type: {host_type}")
                    message = message.format(host_type=host.type)
                    status = False
                    return self.build_response(status, message)

                all_nodes = backend.search(object_type="node",
                                            attribute="uuid",
                                            value="*",
                                            realm=host.realm,
                                            site=host.site,
                                            return_type="name")
                # Check if the joining node is the first node of this site.
                if len(all_nodes) != 1:
                    message = _("Node is not the first node of site: {site_name}")
                    message = message.format(site_name=s.name)
                    status = False
                    return self.build_response(status, message)
                self.master_node_join = True
                self.master_node_join_host_uuid = host.uuid

        # Make host join the realm.
        try:
            host.join_realm(verify_acls=verify_acls,
                            callback=callback)
        except Exception as e:
            config.raise_exception()
            message = _("Error joining realm: {error}")
            message = message.format(error=e)
            status = False
            return self.build_response(status, message)

        # Write changed objects.
        cache.flush()

        # Make sure we clean node from cache to prevent issues when joining
        # node from other site because checksums are not updated for objects
        # from other sites.
        if host.site_uuid != config.site_uuid:
            cache.clear(host.oid)

        log_msg = _("Selecting objects for join response...", log=True)[1]
        self.logger.debug(log_msg)

        # Build list with initial sync objects.
        sync_objects = []

        # Add joining node/host.
        sync_objects.append((host.type, host.uuid))

        # Add realm.
        sync_objects.append(("realm", config.realm_uuid))

        # Add all sites.
        result = backend.search(object_type="site",
                                attribute="name",
                                value="*",
                                return_type="uuid")
        for x in result:
            sync_objects.append(("site", x))

        # Add all units.
        result = backend.search(object_type="unit",
                                attribute="name",
                                value="*",
                                return_type="uuid")
        for x in result:
            sync_objects.append(("unit", x))

        # Add all nodes.
        result = backend.search(object_type="node",
                                attribute="name",
                                value="*",
                                return_type="uuid")
        for x in result:
            sync_objects.append(("node", x))

        # Add all CAs.
        result = backend.search(object_type="ca",
                                attribute="name",
                                value="*",
                                return_type="uuid")
        for x in result:
            sync_objects.append(("ca", x))

        # We also need realmusers group because ssl cert/key files must be
        # owned by this group.
        result = backend.search(object_type="group",
                                attribute="name",
                                value=config.realm_users_group,
                                return_type="uuid")
        for x in result:
            sync_objects.append(("group", x))

        # If this is a master node join we have to add all objects of the site.
        if host.site_uuid != config.site_uuid:
            # Add nodes site.
            sync_objects.append(("site", host.site_uuid))

            # Add all objects of the site.
            for x in config.tree_object_types:
                result = backend.search(object_type=x,
                                        attribute="uuid",
                                        value="*",
                                        return_type="uuid",
                                        site=host.site,
                                        realm=config.realm)
                for uuid in result:
                    sync_objects.append((x, uuid))

                result = backend.search(object_type=x,
                                        attribute="uuid",
                                        value="*",
                                        return_type="uuid",
                                        site=host.site,
                                        realm=config.realm,
                                        template=True)
                for uuid in result:
                    sync_objects.append((x, uuid))
        else:
            # Add base accessgroups. A node gets all of them. A host
            # gets the realm one and no other: it answers one login
            # itself, the offline one, and authorize_token() reads the
            # login interfaces a token is allowed on off that group and
            # off no other -- the client branch there is not a host's.
            # ssh.py asks the same question while it writes
            # authorized_keys. The sync keeps that one group current
            # (Host.get_sync_parameters() names it), but mentions no
            # other, so a host given more at join keeps it for good.
            base_access_groups = config.get_base_objects("accessgroup")
            if host.type != "node":
                base_access_groups = [config.realm_access_group]
            for x in base_access_groups:
                result = backend.search(object_type="accessgroup",
                                        attribute="name",
                                        value=x,
                                        return_type="uuid",
                                        realm=config.realm,
                                        site=config.site)
                for x in result:
                    sync_objects.append(("accessgroup", x))

            # Add base groups.
            groups_to_add = list(config.get_base_objects("group"))
            for x in groups_to_add:
                result = backend.search(object_type="group",
                                        attribute="name",
                                        value=x,
                                        return_type="uuid",
                                        realm=config.realm,
                                        site=config.site)
                for x in result:
                    sync_objects.append(("group", x))

            # Add base roles.
            base_roles = config.get_base_objects("role")
            for x in base_roles:
                result = backend.search(object_type="role",
                                        attribute="name",
                                        value=x,
                                        return_type="uuid",
                                        realm=config.realm,
                                        site=config.site)
                for x in result:
                    sync_objects.append(("role", x))

            # Add base users.
            base_users = config.get_base_objects("user")
            per_site_users = config.get_per_site_objects("user")
            for x in base_users:
                if x in per_site_users:
                    continue
                result = backend.search(object_type="user",
                                        attribute="name",
                                        value=x,
                                        return_type="uuid",
                                        realm=config.realm,
                                        site=config.site)
                for x in result:
                    sync_objects.append(("user", x))

            # Add base scripts. A node only: the sync gives scripts to
            # nodes and not to hosts (script.py registers the sync for
            # nodes only), so a host given them here would keep them
            # for good. A host fetches a script from a node when it
            # runs one (script.get()), and a user's scripts come with
            # the login.
            base_scripts = config.get_base_objects("script")
            if host.type != "node":
                base_scripts = []
            for x in base_scripts:
                result = backend.search(object_type="script",
                                        attribute="name",
                                        value=x,
                                        return_type="uuid",
                                        realm=config.realm,
                                        site=config.site)
                for x in result:
                    sync_objects.append(("script", x))

            # Add base policies.
            base_policies = config.get_base_objects("policy")
            for x in base_policies:
                result = backend.search(object_type="policy",
                                        attribute="name",
                                        value=x,
                                        return_type="uuid",
                                        realm=config.realm,
                                        site=config.site)
                for x in result:
                    sync_objects.append(("policy", x))

            # Add base dictionaries.
            base_dictionaries = config.get_base_objects("dictionary")
            for x in base_dictionaries:
                result = backend.search(object_type="dictionary",
                                        attribute="name",
                                        value=x,
                                        return_type="uuid",
                                        realm=config.realm,
                                        site=config.site)
                for x in result:
                    sync_objects.append(("dictionary", x))

        # Get object configs.
        sync_object_configs = {}
        for x in sync_objects:
            object_type = x[0]
            uuid = x[1]
            o = backend.get_object(object_type=object_type, uuid=uuid)
            # Skip orphan objects.
            if not o:
                log_msg = _("Unable to get object for join request: {uuid} ({object_type})", log=True)[1]
                log_msg = log_msg.format(uuid=uuid, object_type=object_type)
                self.logger.warning(log_msg)
                continue
            # As the code of the host reads it. Where there is no way
            # down the object is left out, as the sync does.
            try:
                object_config = o.get_sync_config(peer=host,
                                    peer_versions=self.peer_config_versions)
            except ConfigDowngradeFailed as e:
                log_msg = _("Not sending object to peer, its code is too old for it: {oid}: {peer}: {error}", log=True)[1]
                log_msg = log_msg.format(oid=o.oid, peer=host.name, error=e)
                self.logger.warning(log_msg)
                continue
            object_id = o.oid.full_oid
            sync_object_configs[object_id] = object_config

        # Build join response.
        self.fotp = stuff.gen_secret(32)
        self.fotp_host_uuid = host.uuid
        join_response = {
                    'fotp'                  : self.fotp,
                    'object_configs'        : sync_object_configs,
                    'master_node_join'      : self.master_node_join,
                    'password_hash_salt'    : config.password_hash_salt,
                    }

        # Encode join response.
        message = self.encode_response(join_response)
        status = True

        # Make sure we clean node from cache to prevent issues when joining
        # node from other site because checksums are not updated for objects
        # from other sites.
        cache.clear(host.oid)

        log_msg = _("Join phase 1 finished successful.", log=True)[1]
        self.logger.debug(log_msg)

        return self.build_response(status, message)

    def finish_join(self, host, host_public_key, callback, fotp=None,
        host_cert=None, host_cert_req=None, site_cert_req=None, site_ca_valid=None):
        """ Finalize realm join of given host. """
        log_msg = _("Trying to finalize realm join: {host_name}", log=True)[1]
        log_msg = log_msg.format(host_name=host.name)
        self.logger.debug(log_msg)
        # Verify FOTP: the final request must follow the first one of
        # this connection, for the same host, and is taken once.
        fotp_valid = False
        if self.fotp \
        and isinstance(fotp, str) \
        and host.uuid == self.fotp_host_uuid:
            if hmac.compare_digest(self.fotp, fotp):
                fotp_valid = True
        self.fotp = None
        self.fotp_host_uuid = None
        if not fotp_valid:
            msg = (_("Access denied: Wrong FOTP"))
            raise OTPmeException(msg)
        # Finalize realm join.
        try:
            host.join_realm(verify_acls=False,
                            cert=host_cert,
                            cert_req=host_cert_req,
                            public_key=host_public_key,
                            finish=True,
                            callback=callback)
        except CertVerifyFailed as e:
            message = _("Error joining realm: {error}")
            message = message.format(error=e)
            status = False
            return self.build_response(status, message)
        except Exception as e:
            config.raise_exception()
            message = _("Error joining realm: {error}")
            message = message.format(error=e)
            status = False
            return self.build_response(status, message)

        # Write changed objects.
        cache.flush()

        # Make sure we clean node from cache to prevent issues when joining
        # node from other site because checksums are not updated for objects
        # from other sites.
        if host.site_uuid != config.site_uuid:
            cache.clear(host.oid)

        # Build final join response.
        join_response = {
                    'host_cert' : host.cert,
                    }

        # Get hosts site.
        site = backend.get_object(object_type="site", uuid=host.site_uuid)
        # Get hosts site CA.
        site_ca = backend.get_object(object_type="ca", uuid=site.ca)

        # If this is a master node join we have to enable nodes site.
        if host.site_uuid != config.site_uuid:
            # Set site master node.
            log_msg = _("Setting site master node: {host_fqdn}", log=True)[1]
            log_msg = log_msg.format(host_fqdn=host.fqdn)
            self.logger.debug(log_msg)

            # Make sure we clean site from cache to prevent issues when joining
            # node from other site because checksums are not updated for objects
            # from other sites.
            cache.clear(site.oid)

            # If we got a CSR for the SITE_CA of a new site sign it.
            if site_cert_req:
                # The common name of the CSR must be the site CA path.
                common_name = site_ca.path
                log_msg = _("Generating CA certificate: {common_name}", log=True)[1]
                log_msg = log_msg.format(common_name=common_name)
                self.logger.debug(log_msg)
                if site.sub:
                    parent_site = backend.get_object(object_type="site", uuid=site.sub)
                    ca = backend.get_object(object_type="ca", uuid=parent_site.ca)
                else:
                    realm = backend.get_object(object_type="realm",
                                            uuid=config.realm_uuid)
                    ca = backend.get_object(object_type="ca", uuid=realm.ca)
                try:
                    cert, key = ca.create_ca_cert(common_name,
                                                cert_req=site_cert_req,
                                                valid=site_ca_valid,
                                                verify_acls=False,
                                                callback=callback)
                except Exception as e:
                    cert = None
                    log_msg = _("Error signing CSR: {e}", log=True)[1]
                    log_msg = log_msg.format(e=e)
                    self.logger.warning(log_msg)
                # Add cert to local remote site object.
                site_ca.set_cert(cert=cert, callback=callback)

                # Write CA.
                try:
                    site_ca._write(callback=callback)
                except Exception as e:
                    message, log_msg = _("Failed to write site CA: {error}", log=True)
                    message = message.format(error=e)
                    log_msg = log_msg.format(error=e)
                    self.logger.critical(log_msg)
                    return self.build_response(False, message)
                # Make sure we clean CA from cache to prevent issues when joining
                # node from other site because checksums are not updated for objects
                # from other sites.
                cache.clear(site_ca.oid)
                # Add cert to response.
                join_response['ca_cert'] = cert

        # Make sure host is enabled.
        try:
            host.enable(force=True,
                        verify_acls=False,
                        callback=callback)
        except Exception as e:
            log_msg = _("Error enabling {host_type}: {error}", log=True)[1]
            log_msg = log_msg.format(host_type=host.type, error=e)
            self.logger.debug(log_msg)

        # Write changed objects.
        cache.flush()

        # Build join message.
        msg = []
        host_desc = f"{host.type[0].upper()}{host.type[1:]}"
        message_text, log_msg = _("{host_desc} {host_name} joined realm {realm}.", log=True)
        message_text = message_text.format(host_desc=host_desc, host_name=host.name, realm=config.realm)
        log_msg = log_msg.format(host_desc=host_desc, host_name=host.name, realm=config.realm)
        msg.append(message_text)

        # Only hosts from own site can leave the realm.
        if host.site_uuid == config.site_uuid:
            if host.lotp_enabled and host.lotp:
                x = _("You can use the following LOTP to leave the realm: {lotp}")
                x = x.format(lotp=host.lotp)
                msg.append(x)

        ## Make sure all online nodes gets new node object.
        #if host.type == "node":
        #    self.update_node_object(host)

        # Add join message to response.
        join_response['message'] = "\n".join(msg)

        # Encode join response.
        message = self.encode_response(join_response)
        status = True

        # Write changed objects.
        cache.flush()

        # Now the site certificate and CRL of the master node may come.
        if self.master_node_join \
        and host.uuid == self.master_node_join_host_uuid:
            self.master_node_join_finished = True

        self.logger.info(log_msg)
        return self.build_response(status, message)

    def handle_join_command(self, host_name, host_type,
        host, jotp_join, force, _request, finish):
        """ Handle join command. """
        # Check host join status.
        if host and host.joined and not force:
            host_desc = f"{host.type[0].upper()}{host.type[1:]}"
            msg = _("WARNING: {host_desc} has already joined this realm. Please use -f to override.")
            msg = msg.format(host_desc=host_desc)
            raise OTPmeException(msg)

        if host and jotp_join:
            # Make sure JOTP is enabled for host/node.
            if not host.jotp_enabled:
                msg = _("JOTP disabled for host: {host}")
                msg = msg.format(host=host)
                raise OTPmeException(msg)

        # Try to get host unit.
        try:
            host_unit = _request['unit']
        except Exception:
            host_unit = None

        # Set default unit.
        if not host_unit:
            if host_type == "node":
                host_unit = config.get_default_unit("node")
            else:
                host_unit = config.get_default_unit("host")

        # Check host type.
        if not host_type in self.supported_host_types:
            msg = _("Unknown host type: {host_type}")
            msg = msg.format(host_type=host_type)
            raise OTPmeException(msg)

        ## Only admin users may join nodes.
        #if host_type == "node":
        #    if self.authenticated and not config.auth_token.is_admin():
        #        msg = _("Permission denied.")
        #        raise OTPmeException(msg)

        if host_type == "host":
            if self.request_site.name != config.site:
                msg = _("Cannot join host of other site.")
                raise OTPmeException(msg)

        if host:
            replace_existing_host = False
            # Admin users may override existing node/host.
            if self.authenticated and config.auth_token.is_admin():
                if force:
                    replace_existing_host = True

            # Check type of existing host.
            if host.type != host_type:
                if replace_existing_host:
                    host.delete(force=True)
                    host = None
                else:
                    msg = _("{host_type} already exists: {host_name}")
                    msg = msg.format(host_type=host.type, host_name=host.name)
                    raise OTPmeException(msg)

            # Verify host unit.
            if host:
                if host_unit != host.unit:
                    if replace_existing_host:
                        host.delete(force=True)
                        host = None
                    else:
                        msg = _("{host_type} already exists in unit: {unit}")
                        msg = msg.format(host_type=host.type, unit=host.unit)
                        raise OTPmeException(msg)

        if finish:
            # When finalizing the join process we need an JOTP.
            if not self.authenticated and not jotp_join:
                msg = (_("Need JOTP to finalize join process."))
                raise OTPmeException(msg)

            # When finalizing the join process the host must exist.
            if not host:
                # The name: this method gets no FQDN.
                msg, log_msg = _("Unknown {host_type}: {host_fqdn}", log=True)
                msg = msg.format(host_type=host_type, host_fqdn=host_name)
                log_msg = log_msg.format(host_type=host_type, host_fqdn=host_name)
                log_msg = f"Join phase 2 error: {log_msg}"
                self.logger.debug(log_msg)
                # Prevent hostname testing for not authenticated users.
                if not self.authenticated:
                    msg = (_("Access denied."))
                raise OTPmeException(msg)

            # Try to get host cert.
            try:
                host_cert = _request['host_cert']
            except Exception:
                host_cert = None
            # Try to get host cert request.
            try:
                host_cert_req = _request['host_cert_req']
            except Exception:
                host_cert_req = None
            # Try to get CSR for new site CA.
            try:
                site_cert_req = _request['site_cert_req']
            except Exception:
                site_cert_req = None
            # Days the site CA certificate is to be valid ("join
            # --ca-valid"), None for default_ca_validity.
            site_ca_valid = _request.get('site_ca_valid')
            if site_ca_valid is not None:
                if isinstance(site_ca_valid, bool) \
                or not isinstance(site_ca_valid, int) \
                or site_ca_valid < 1:
                    message = _("Invalid CA validity: {valid}")
                    message = message.format(valid=site_ca_valid)
                    return self.build_response(False, message)
            # Try to get host public key.
            try:
                host_public_key = _request['host_public_key']
            except Exception:
                host_public_key = None
            # Try FOTP.
            try:
                fotp = _request['fotp']
            except Exception:
                fotp = None

            # Try to finalize join process of host.
            return self.finish_join(host, host_public_key,
                                    fotp=fotp, host_cert=host_cert,
                                    host_cert_req=host_cert_req,
                                    site_cert_req=site_cert_req,
                                    site_ca_valid=site_ca_valid,
                                    callback=self.callback)

        # If we got a JOTP the host must already exist to proceed.
        if jotp_join and not host:
            msg, log_msg = _("Join phase 1 error: Unknown {host_type}: {host_fqdn}", log=True)
            msg = msg.format(host_type=host_type, host_fqdn=host_name)
            log_msg = log_msg.format(host_type=host_type, host_fqdn=host_name)
            self.logger.debug(log_msg)
            raise OTPmeException(msg)

        # Try to join host.
        return self.join_realm(self.request_site,
                            host_type,
                            host_name,
                            host_unit,
                            host,
                            self.callback,
                            force=force)

    def handle_leave_command(self, host_fqdn, host, lotp_leave, _request):
        """ Handle leave command. """
        # When leaving the realm the host must exist. ;)
        if not host:
            msg, log_msg = _("Unknown host: {host_fqdn}", log=True)
            msg = msg.format(host_fqdn=host_fqdn)
            log_msg = log_msg.format(host_fqdn=host_fqdn)
            self.logger.warning(log_msg)
            # Prevent hostname testing for not authenticated users.
            if not self.authenticated:
                msg = (_("Access denied."))
            raise OTPmeException(msg)

        # On leave a client cert must be sent by the client.
        if not self.peer:
            msg, log_msg = _("Cannot leave host connected without valid client cert: {host_fqdn}", log=True)
            msg = msg.format(host_fqdn=host_fqdn)
            log_msg = log_msg.format(host_fqdn=host_fqdn)
            self.logger.warning(log_msg)
            raise OTPmeException(msg)

        # If a host/node is connected, it may only leave itself.
        if host.uuid != self.peer.uuid:
            msg = _("Access denied: Connected {peer_type} does not match leave target: {peer_name} <> {host_name}")
            msg = msg.format(peer_type=self.peer.type,
                            peer_name=self.peer.name,
                            host_name=host.name)
            raise OTPmeException(msg)

        # Cannot leave host from other site.
        if host.site_uuid != config.site_uuid:
            msg = _("Cannot leave {host_type} from other site: {host_name}")
            msg = msg.format(host_type=host.type, host_name=host.name)
            raise OTPmeException(msg)

        log_msg = _("Trying to leave realm for {host_type}: {host_name}", log=True)[1]
        log_msg = log_msg.format(host_type=host.type, host_name=host.name)
        self.logger.debug(log_msg)

        # Make sure the given FQDN matches the client cert of the
        # connecting host.
        if self.client_cn != host.fqdn:
            msg = _("Access denied: Client certificate does not match host FQDN: {client_cn} {host_fqdn}")
            msg = msg.format(client_cn=self.client_cn, host_fqdn=host.fqdn)
            raise OTPmeException(msg)
        # The LOTP was proven by the decryption of the request.
        if lotp_leave:
            # Make sure LOTP is enabled for host/node.
            if not host.lotp_enabled:
                msg = _("LOTP disabled for host: {host}")
                msg = msg.format(host=host)
                raise OTPmeException(msg)

        # Without valid LOTP the user must be authenticated.
        if not lotp_leave and not self.authenticated:
            msg = (_("Access denied: Not authenticated"))
            raise OTPmeException(msg)

        try:
            keep_cert = _request['keep_cert']
        except Exception:
            keep_cert = False

        try:
            keep_host = _request['keep_host']
        except Exception:
            keep_host = False

        if keep_cert:
            keep_host = True

        # If the user is authenticated (not used a LOTP) we have to verify
        # ACLs when calling leave_realm().
        if self.authenticated:
            verify_acls = True
        else:
            verify_acls = False

        # Make host leave the realm.
        if keep_host:
            try:
                host.leave_realm(keep_cert=keep_cert,
                                verify_acls=verify_acls,
                                callback=self.callback)
            except Exception as e:
                msg = _("Error leaving realm: {error}")
                msg = msg.format(error=e)
                raise OTPmeException(msg) from e

            try:
                # The host/node left the realm. So we cannot shutdown its
                # services via clusterd connection.
                host.disable(force=True,
                            offline=True,
                            verify_acls=False,
                            callback=self.callback)
            except Exception as e:
                msg = _("Error disabling {host_type}: {error}")
                msg = msg.format(host_type=host.type, error=e)
                raise OTPmeException(msg) from e
        else:
            try:
                host.delete(force=True,
                            verify_acls=False,
                            callback=self.callback)
            except Exception as e:
                msg = _("Error deleting {host_type}: {error}")
                msg = msg.format(host_type=host.type, error=e)
                raise OTPmeException(msg) from e

        # Write changed objects.
        cache.flush()

        # Make sure all online nodes gets node object updated (disabled).
        if host.type == "node":
            self.update_node_object(host)

        # Build leave response.
        status = True
        host_desc = f"{host.type[0].upper()}{host.type[1:]}"
        message, log_msg = _("{host_desc} {host_name} left realm {realm}.", log=True)
        message = message.format(host_desc=host_desc, host_name=host.name, realm=config.realm)
        log_msg = log_msg.format(host_desc=host_desc, host_name=host.name, realm=config.realm)
        self.logger.info(log_msg)
        if host.allow_jotp_rejoin:
            message_add = _("{msg}\nYou can use the following JOTP to re-join the {host_type}: {jotp}")
            message = message_add.format(msg=message, host_type=host.type, jotp=host.jotp)
        message = self.encode_response(message)
        return self.build_response(status, message)

    def _process(self, command, command_args, **kwargs):
        """ Handle join data received from join_handler """
        # All valid commands.
        valid_commands = [
                        "join",
                        "leave",
                        "add_ca_crl",
                        "add_site_cert",
                        ]

        if config.site_init:
            message = (_("Cannot join while site init is running."))
            status = False
            return self.build_response(status, message)

        # Check if we got a valid command.
        if not command in valid_commands:
            message = _("Unknown command: {command}")
            message = message.format(command=command)
            status = False
            return self.build_response(status, message)

        # Get join request.
        try:
            _request = command_args['request']
        except Exception:
            message = _("No request found.")
            status = False
            return self.build_response(status, message)

        # Try to get site to join host to.
        try:
            site = command_args['site']
        except Exception:
            site = config.site

        # Try to get FQDN of host/node.
        try:
            host_fqdn = command_args['host_fqdn']
        except Exception:
            message, log_msg = _("JOIN_INCOMPLETE_COMMAND: Missing host FQDN.", log=True)
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)

        # Load site.
        self.request_site = backend.get_object(object_type="site",
                                realm=config.realm,
                                name=site)
        if not self.request_site:
            message, log_msg = _("Unknown site: {site}", log=True)
            message = message.format(site=site)
            log_msg = log_msg.format(site=site)
            self.logger.warning(log_msg)
            status = False
            return self.build_response(status, message)

        # Get hostname from FQDN.
        host_name = host_fqdn.split(".")[0]

        # Try to get host type.
        try:
            host_type = command_args['host_type']
        except Exception:
            host_type = "host"

        if host_type == "node":
            search_attrs = {
                            'uuid'      : {'value':"*"},
                            'enabled'   : {'value':True},
                        }
            enabled_nodes = backend.search(object_type="node",
                                        attributes=search_attrs,
                                        realm=config.realm,
                                        site=config.site,
                                        return_type="name")
            missing_nodes = []
            member_nodes = multiprocessing.member_nodes
            for node_name in enabled_nodes:
                if node_name == config.host_data['name']:
                    continue
                if node_name == host_name:
                    continue
                if node_name in member_nodes:
                    continue
                missing_nodes.append(node_name)
            if missing_nodes:
                status = False
                missing_nodes = " ".join(missing_nodes)
                message = _("Please wait for nodes to join the cluster: {missing_nodes}")
                message = message.format(missing_nodes=missing_nodes)
                return self.build_response(status, message)

        # Get host object.
        try:
            host = self.get_host(host_name)
        except Exception as e:
            config.raise_exception()
            message, log_msg = _("Failed to get {host_type}: {error}", log=True)
            message = message.format(host_type=host_type, error=e)
            log_msg = log_msg.format(host_type=host_type, error=e)
            self.logger.debug(log_msg)
            status = False
            return self.build_response(status, message)

        if command == "join" and host:
            if host.site != self.request_site.name:
                message, log_msg = _("Cannot join {host_type} from site {site}.", log=True)
                message = message.format(host_type=host_type, site=host.site)
                log_msg = log_msg.format(host_type=host_type, site=host.site)
                self.logger.warning(log_msg)
                status = False
                return self.build_response(status, message)
            if host.type != host_type:
                message, log_msg = _("{host_type} with name {host_name} already exists.", log=True)
                message = message.format(host_type=host.type, host_name=host_name)
                log_msg = log_msg.format(host_type=host.type, host_name=host_name)
                self.logger.warning(log_msg)
                status = False
                return self.build_response(status, message)

        # Check if we got an encrypted request.
        try:
            encrypted = command_args['encrypted']
        except Exception:
            encrypted = False

        if not self.session_otp:
            if host:
                if command == "leave":
                    self.session_otp = host.lotp
                    self.session_otp_type = "LOTP"
                else:
                    self.session_otp = host.jotp
                    self.session_otp_type = "JOTP"
                self.session_otp_host_uuid = host.uuid

        session_key = None
        session_enc_mod = None
        if encrypted:
            if not host:
                message, log_msg = _("Unknown {host_type}: {host_name}", log=True)
                message = message.format(host_type=host_type, host_name=host_name)
                log_msg = log_msg.format(host_type=host_type, host_name=host_name)
                self.logger.debug(log_msg)
                status = False
                return self.build_response(status, message)
            # Make sure host does have a JOTP/LOTP.
            if not self.session_otp:
                message, log_msg = _("Permission denied: Host does not have a {otp_type} set", log=True)
                message = message.format(otp_type=self.session_otp_type)
                log_msg = log_msg.format(otp_type=self.session_otp_type)
                self.logger.debug(log_msg)
                status = False
                return self.build_response(status, message)
            # The key of this connection is that of one host and of one
            # OTP type: it proves nothing for any other.
            if host.uuid != self.session_otp_host_uuid:
                message, log_msg = _("Permission denied: Encrypted request for other host: {host_name}", log=True)
                message = message.format(host_name=host_name)
                log_msg = log_msg.format(host_name=host_name)
                self.logger.warning(log_msg)
                status = False
                return self.build_response(status, message)
            if command == "leave":
                need_otp_type = "LOTP"
            else:
                need_otp_type = "JOTP"
            if self.session_otp_type != need_otp_type:
                message, log_msg = _("Permission denied: Encrypted {command} request needs a {otp_type}", log=True)
                message = message.format(command=command, otp_type=need_otp_type)
                log_msg = log_msg.format(command=command, otp_type=need_otp_type)
                self.logger.warning(log_msg)
                status = False
                return self.build_response(status, message)
            # Make sure request includes encryption type.
            try:
                enc_type = command_args['enc_type']
            except Exception:
                message, log_msg = _("Got encrypted join request without encryption type.",  log=True)
                self.logger.debug(log_msg)
                status = False
                return self.build_response(status, message)
            # Make sure request includes key salt.
            try:
                key_salt = command_args['key_salt']
            except Exception:
                message, log_msg = _("Got encrypted join request without key salt.", log=True)
                self.logger.debug(log_msg)
                status = False
                return self.build_response(status, message)
            # Make sure request includes JOTP hash type.
            try:
                otp_hash_type = command_args['otp_hash_type']
            except Exception:
                message, log_msg = _("Got encrypted join request without JOTP hash type.", log=True)
                self.logger.debug(log_msg)
                status = False
                return self.build_response(status, message)
            # Check if we support the hash type.
            if otp_hash_type not in config.get_hash_types():
                message, log_msg = _("Server does not support hash type: {hash_type}", log=True)
                message = message.format(hash_type=otp_hash_type)
                log_msg = log_msg.format(hash_type=otp_hash_type)
                self.logger.debug(log_msg)
                status = False
                return self.build_response(status, message)

            # Try to load session encryption.
            try:
                session_enc_mod = config.get_encryption_module(enc_type)
            except Exception as e:
                message = _("Failed to load session encryption: {error}")
                message = message.format(error=e)
                status = False
                return self.build_response(status, message, encrypt=False)
            # Get encryption key from JOTP.
            try:
                x = session_enc_mod.derive_key(self.session_otp,
                                    salt=key_salt,
                                    hash_type=otp_hash_type)
            except Exception as e:
                message, log_msg = _("Failed to generate decryption key: {error}", log=True)
                message = message.format(error=e)
                log_msg = log_msg.format(error=e)
                self.logger.debug(log_msg)
                status = False
                return self.build_response(status, message)
            session_key = x['key']

        # Decode/decrypt join request.
        try:
            _request = json.decode(_request,
                                encryption=session_enc_mod,
                                encoding="base64",
                                enc_key=session_key)
        except Exception as e:
            if encrypted:
                message, log_msg = _("Failed to decrypt request. Wrong {otp_type}?", log=True)
                message = message.format(otp_type=self.session_otp_type.upper())
                log_msg = log_msg.format(otp_type=self.session_otp_type.upper())
            else:
                message, log_msg = _("Failed to decode request: {error}", log=True)
                message = message.format(error=e)
                log_msg = log_msg.format(error=e)
            self.logger.debug(log_msg)
            status = False
            return self.build_response(status, message)

        # The response goes back encrypted as the request came.
        self.response_enc_mod = session_enc_mod
        self.response_enc_key = session_key

        # For encrypted requests (e.g. JOTP) we have to make sure that request
        # args match command args (e.g. no MITM).
        if encrypted:
            try:
                r_command = _request['command']
            except Exception:
                message = _("Request is missing command.")
                status = False
                return self.build_response(status, message)
            try:
                r_site = _request['site']
            except Exception:
                r_site = config.site
            try:
                r_host_fqdn = _request['host_fqdn']
            except Exception:
                message = _("Request is missing FQDN.")
                status = False
                return self.build_response(status, message)
            try:
                r_host_name = _request['host_name']
            except Exception:
                message = _("Request is missing hostname.")
                status = False
                return self.build_response(status, message)
            if r_command != command:
                message = _("Command missmatch of encrypted request: {command} <> {r_command}")
                message = message.format(command=command, r_command=r_command)
                status = False
                return self.build_response(status, message)
            if r_site != site:
                message = _("Site argument mismatch of encrypted request: {site} <> {r_site}")
                message = message.format(site=site, r_site=r_site)
                status = False
                return self.build_response(status, message)
            if r_host_fqdn != host_fqdn:
                message = _("FQDN argument mismatch of encrypted request: {host_fqdn} <> {r_host_fqdn}")
                message = message.format(host_fqdn=host_fqdn, r_host_fqdn=r_host_fqdn)
                status = False
                return self.build_response(status, message)
            if r_host_name != host_name:
                message = _("Hostname argument mismatch of encrypted request: {host_name} <> {r_host_name}")
                message = message.format(host_name=host_name, r_host_name=r_host_name)
                status = False
                return self.build_response(status, message)

        # Try to get force parameter.
        try:
            force = _request['force']
        except Exception:
            force = False

        # A JOTP join or LOTP leave is a request that could be decrypted
        # with the key of that OTP. The OTP itself never goes over the
        # wire, and what the request says about it counts for nothing.
        jotp_join = False
        lotp_leave = False
        if encrypted:
            if self.session_otp_type == "JOTP":
                jotp_join = True
            if self.session_otp_type == "LOTP":
                lotp_leave = True

        # Try to get finish flag.
        try:
            finish = _request['finish']
        except Exception:
            finish = False

        # What the code of the host reads. One that does not say it
        # runs code from before the versions were counted, and reads
        # version 1 of everything. See OTPmeObject.get_sync_config().
        try:
            self.peer_config_versions = _request['config_versions'] or {}
        except Exception:
            self.peer_config_versions = {}

        # We need at least JOTP/LOTP or an authenticated user.
        if not jotp_join and not lotp_leave and not self.authenticated:
            message = (_("Please auth first."))
            status = status_codes.NEED_HOST_AUTH
            return self.build_response(status, message)

        # Check join ACL.
        if command == "join" and not jotp_join:
            result = backend.search(object_type="accessgroup",
                                    attribute="name",
                                    value=config.join_access_group,
                                    realm=config.realm,
                                    site=config.site,
                                    return_type="instance")
            join_access_group = result[0]
            join_acl = f"join:{host_type}"
            if not join_access_group.verify_acl(join_acl):
                message = denied_msg(join_access_group, join_acl)
                log_msg = _("Permission denied.", log=True)[1]
                self.logger.warning(log_msg)
                status = False
                return self.build_response(status, message)

        # Check leave ACL.
        if command == "leave" and not lotp_leave:
            result = backend.search(object_type="accessgroup",
                                    attribute="name",
                                    value=config.join_access_group,
                                    realm=config.realm,
                                    site=config.site,
                                    return_type="instance")
            join_access_group = result[0]
            join_acl = f"leave:{host_type}"
            if not join_access_group.verify_acl(join_acl):
                message = denied_msg(join_access_group, join_acl)
                log_msg = _("Permission denied.", log=True)[1]
                self.logger.warning(log_msg)
                status = False
                return self.build_response(status, message)

        if not self.job_uuid:
            # Add callback with job UUID needed for proper object locking.
            self.job_uuid = stuff.gen_uuid()
        if not self.callback:
            self.callback = JobCallback(uuid=self.job_uuid, client=self.client)
            # Disable sending of client messages, raise exceptions instead.
            self.callback.disable()

        # Add blocker to prevent master failover while host/node join.
        if self.job_uuid not in multiprocessing.get_master_failover_blocker():
            add_job = False
            if command == "join":
                add_job = True
                auth_token = "JOTP"
                name = f"join {host_type} {host_name}"
            elif command == "leave":
                add_job = True
                auth_token = "LOTP"
                name = f"leave {host_type} {host_name}"
            if add_job:
                if config.auth_token:
                    auth_token = config.auth_token.rel_path
                multiprocessing.add_master_failover_blocker(name,
                                                blocker_id=self.job_uuid,
                                                auth_token=auth_token)
        if command == "join":
            try:
                join_result = self.handle_join_command(host_name,
                                                host_type,
                                                host,
                                                jotp_join,
                                                force,
                                                _request,
                                                finish)
            except Exception as e:
                multiprocessing.del_master_failover_blocker(self.job_uuid)
                message = str(e)
                log_msg = message
                self.logger.warning(log_msg)
                status = False
                return self.build_response(status, message)
            if finish:
                multiprocessing.del_master_failover_blocker(self.job_uuid)
            return join_result

        if command == "leave":
            try:
                leave_result = self.handle_leave_command(host_fqdn,
                                                        host,
                                                        lotp_leave,
                                                        _request)
            except Exception as e:
                status = False
                message = str(e)
                log_msg = message
                self.logger.warning(log_msg)
                multiprocessing.del_master_failover_blocker(self.job_uuid)
                return self.build_response(status, message)
            multiprocessing.del_master_failover_blocker(self.job_uuid)
            return leave_result

        if command == "add_site_cert":
            status = False
            message = (_("Permission denied"))
            # If this is a master node join we may have to update site cert.
            # Bind to the exact host that was master-node-joined so a peer
            # cannot push a certificate for an arbitrary foreign site.
            if self.master_node_join_finished \
            and host \
            and host.uuid == self.master_node_join_host_uuid:
                # Get hosts site.
                site = backend.get_object(object_type="site",
                                        uuid=host.site_uuid)
                # Try to get cert.
                try:
                    cert = _request['cert']
                except Exception:
                    status = False
                    message = (_("Malformed command: missing certificate"))
                    return self.build_response(status, message)
                # Add cert to local remote site object.
                site.cert = cert
                # Save object.
                try:
                    site._write(callback=self.callback)
                    status = True
                    message = (_("CRL update successful"))
                except Exception as e:
                    status = False
                    message = _("Failed to update CRL: {error}")
                    message = message.format(error=e)
                # Write changed objects.
                cache.flush()
                # Make sure we clean site from cache to prevent issues
                # when joining node from other site because checksums
                # are not updated for objects from other sites.
                cache.clear(site.oid)
                # The object has the cert now, the ssl dir of this node
                # not: the sync of a master node takes the certs of other
                # sites only when asked for (they are pinned), so nobody
                # wrote it, and no sync connection to the new site worked.
                # Replaced if there: this is the first node of that site,
                # and a site added anew under an old name has a new cert.
                if status:
                    from otpme.lib import host as _host
                    try:
                        owner, group, mode = _host.get_file_owner_group(config.ssl_site_cert_file)
                        _host.write_site_certs([{'name'  : site.name,
                                                'realm' : site.realm,
                                                'cert'  : cert}],
                                                True, owner, group, mode)
                    except Exception as e:
                        log_msg = _("Failed to write site certificate: {site}: {error}", log=True)[1]
                        log_msg = log_msg.format(site=site.name, error=e)
                        self.logger.warning(log_msg)

            return self.build_response(status, message)

        if command == "add_ca_crl":
            status = False
            message = (_("Permission denied"))
            # If this is a master node join we have to update sites CRL.
            # Bind to the exact host that was master-node-joined so a peer
            # cannot overwrite an arbitrary foreign site's CRL.
            if self.master_node_join_finished \
            and host \
            and host.uuid == self.master_node_join_host_uuid \
            and host.type == "node" and host.site_uuid != config.site_uuid:
                # Get hosts site.
                site = backend.get_object(object_type="site",
                                        uuid=host.site_uuid)
                # Enable site if needed.
                if not site.enabled:
                    log_msg = _("Enabling site: {site_name}", log=True)[1]
                    log_msg = log_msg.format(site_name=site.name)
                    self.logger.debug(log_msg)
                    site.enable(force=True,
                                verify_acls=False,
                                run_policies=False,
                                callback=self.callback)
                    # Write site.
                    try:
                        site._write(callback=self.callback)
                    except Exception as e:
                        message, log_msg = _("Failed to write site: {error}", log=True)
                        message = message.format(error=e)
                        log_msg = log_msg.format(error=e)
                        self.logger.critical(log_msg)
                        return self.build_response(False, message)
                # Try to get CRL.
                try:
                    crl = _request['crl']
                except Exception:
                    status = False
                    message = (_("Malformed command: missing CRL"))
                    return self.build_response(status, message)
                # Get hosts site CA.
                site_ca = backend.get_object(object_type="ca",
                                            uuid=site.ca)
                # Add CRL to local remote site object.
                try:
                    site_ca.set_crl(crl)
                    site_ca._write(callback=self.callback)
                    status = True
                    message = (_("CRL update successful"))
                except Exception as e:
                    status = False
                    message = _("Failed to update CRL: {error}")
                    message = message.format(error=e)
                # Make sure we clean CA from cache to prevent issues
                # when joining node from other site because checksums
                # are not updated for objects from other sites.
                cache.clear(site_ca.oid)
                # Update realm CA data.
                site_ca.update_realm_ca_data()
                # NOTE: reload is done in realm.update_ca_data()
                ## Reload after adding new CRL.
                #self._send_daemon_msg(daemon="controld",
                #                        command="reload",
                #                        timeout=1)
                ## Make sure member nodes do a daemon reload.
                #cluster_daemon_reload()

            return self.build_response(status, message)

    def update_node_object(self, node):
        # Make sure all online nodes gets the node object updated.
        online_nodes = multiprocessing.get_list(name="otpme_online_nodes")
        for node_name in online_nodes:
            # Skip joining node.
            if node_name == node.name:
                continue
            # Skip ourselves.
            if node_name == config.host_data['name']:
                continue
            try:
                socket_uri = stuff.get_daemon_socket("clusterd", node_name)
            except Exception as e:
                socket_uri = None
                log_msg = _("Failed to get daemon socket: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
            if socket_uri:
                try:
                    clusterd_conn = connections.get("clusterd",
                                                    timeout=None,
                                                    socket_uri=socket_uri)
                except Exception as e:
                    clusterd_conn = None
                    log_msg = _("Failed to get cluster connection: {node_name}: {error}", log=True)[1]
                    log_msg = log_msg.format(node_name=node_name, error=e)
                    self.logger.warning(log_msg)
            if clusterd_conn:
                try:
                    clusterd_conn.write(object_id=node.oid.full_oid,
                                    object_configs=node.object_config.copy())
                except Exception as e:
                    log_msg = _("Failed to update node object: {node}: {error}", log=True)[1]
                    log_msg = log_msg.format(node=node, error=e)
                    self.logger.warning(log_msg)
                clusterd_conn.close()

    def _close(self):
        pass

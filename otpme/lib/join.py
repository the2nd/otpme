# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import shutil

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import oid
from otpme.lib import net
from otpme.lib import host
from otpme.lib import json
from otpme.lib import cache
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import backend
from otpme.lib import nsscache
from otpme.lib import filetools
from otpme.lib.pki import utils
from otpme.lib import init_otpme
from otpme.lib import connections
from otpme.lib import sign_key_cache
from otpme.lib.messages import message
#from otpme.lib.messages import error_message
from otpme.lib.job.callback import JobCallback
#from otpme.lib.protocols.client.sync1 import validate_received_object

from otpme.lib.exceptions import *

logger = config.logger

def rename_fqdn(host_fqdn, host_name):
    """ <host_fqdn> with <host_name> as its name. The domain to find the
    joind in stays that of <host_fqdn>. """
    if "." in host_name:
        msg = _("Hostname must not contain a dot: {host_name}")
        msg = msg.format(host_name=host_name)
        raise OTPmeException(msg)
    domain_part = ".".join(host_fqdn.split(".")[1:])
    if not domain_part:
        return host_name
    return f"{host_name}.{domain_part}"

class JoinHandler(object):
    def __init__(self):
        self.realm = None
        self.site = None
        self.unit = None
        self.username = None
        self.socket_uri = None
        self.host_name = None
        self.host_type = None
        self.host_fqdn = None
        self.jotp_join = False
        self._my_site = None
        self._my_site_ca = None
        self.encrypt_session = False
        self.otp_hash_type = None
        self.session_key = None
        self.session_key_salt = None
        self.session_enc_algo = config.disk_encryption
        self.session_enc_algo_mod = config.disk_encryption_mod
        self._current_action = None

    def send(self, command, command_args, request, **kwargs):
        """ Send request to joind. """
        # Get connection to joind.
        joind_conn = self.get_daemon_conn(**kwargs)
        # Handle encryption.
        enc_key = None
        enc_mod = None
        if self.encrypt_session:
            enc_key = self.session_key
            enc_mod = self.session_enc_algo_mod
            # Add key salt to command args.
            command_args['encrypted'] = True
            command_args['enc_type'] = self.session_enc_algo
            command_args['key_salt'] = self.session_key_salt
            command_args['otp_hash_type'] = self.otp_hash_type
        # Encode join request.
        request = json.encode(request,
                            encoding="base64",
                            encryption=enc_mod,
                            enc_key=enc_key)
        # Add request.
        command_args['request'] = request
        # Send request.
        status, \
        status_code, \
        response, \
        binary_data = joind_conn.send(command, command_args)
        # Decode/decrypt response.
        if response.startswith("JSON"):
            response = json.decode(response,
                                encoding="base64",
                                encryption=enc_mod,
                                enc_key=enc_key)
        return status, status_code, response

    def get_daemon_conn(self, realm, site, socket_uri=None,
        username=None, password=None, lotp=None,
        trust_site_cert=False, check_site_cert=None,
        fingerprint_digest="sha256"):
        """ Get connection to joind. """
        auto_auth = True
        auto_preauth = False
        site_ident = False
        trust_site_cert_fp = None
        if self._current_action == "join":
            if self.jotp_join:
                auto_auth = False
                auto_preauth = True
            if not trust_site_cert:
                if check_site_cert:
                    trust_site_cert_fp = check_site_cert
            site_ident = True
            request_jwt = False
            verify_preauth = False
            verify_server = False
            allow_untrusted = True
            check_connected_site = False
        elif self._current_action == "leave":
            if lotp:
                auto_auth = False
                auto_preauth = True
            request_jwt = True
            verify_preauth = True
            verify_server = True
            allow_untrusted = False
            check_connected_site = True
        else:
            msg = _("Cannot connect without action.")
            raise OTPmeException(msg)

        # Get connection to joind.
        try:
            joind_conn = connections.get("joind",
                                    realm=realm,
                                    site=site,
                                    socket_uri=socket_uri,
                                    username=username,
                                    password=password,
                                    site_ident=site_ident,
                                    site_ident_digest=fingerprint_digest,
                                    trust_site_cert=trust_site_cert,
                                    trust_site_cert_fp=trust_site_cert_fp,
                                    use_ssh_agent=config.use_ssh_agent,
                                    use_smartcard=config.use_smartcard,
                                    auto_auth=auto_auth,
                                    auto_preauth=auto_preauth,
                                    interactive=True,
                                    use_ssl=True,
                                    use_agent=False,
                                    start_otpme_agent=False,
                                    encrypt_session=False,
                                    request_jwt=request_jwt,
                                    verify_server=verify_server,
                                    verify_preauth=verify_preauth,
                                    allow_untrusted=allow_untrusted,
                                    check_connected_site=check_connected_site,
                                    timeout=30)
        except Exception as e:
            config.raise_exception()
            msg = _("Unable to connect to join daemon: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        return joind_conn

    def init_host(self):
        """ Init OTPme. """
        # Reload config and init OTPme after objects have been added. We need to
        # init in API mode because no daemons are running yet because we may need to
        # modify our node object below.
        config.reload()
        config.use_api = True
        init_otpme()
        config.use_api = False
        # Get our site + CA.
        self._my_site = backend.get_object(object_type="site", uuid=config.site_uuid)
        self._my_site_ca = backend.get_object(object_type="ca", uuid=self._my_site.ca)
        # Get our host.
        self._my_host = backend.get_object(object_type=self.host_type, uuid=config.uuid)

    def get_domain(self, realm=None, site=None, host_fqdn=None):
        """ Get domain from args. """
        # Build search domain from realm/site.
        if site and realm:
            domain = f"{site}.{realm}"
            return domain
        # Try to get search domain from host FQDN.
        domain = ".".join(host_fqdn.split(".")[1:])
        if domain:
            return domain
        msg = _("Unable to get domain from host FQDN: {fqdn}")
        msg = msg.format(fqdn=host_fqdn)
        raise OTPmeException(msg)

    def complete_args(self, realm=None, site=None, host_fqdn=None,
        domain=None, socket_uri=None, username=None):
        """ Complete args. """
        # Try to get OTPme realm from command line.
        if realm is None:
            realm = config.connect_realm

        # Try to get OTPme site from command line.
        if site is None:
            site = config.connect_site

        # Get Domain.
        if not domain:
            domain = self.get_domain(realm, site, host_fqdn)

        # Try to get joind URI via DNS.
        if not socket_uri:
            socket_uri = net.get_daemon_uri("joind", domain)
            if socket_uri:
                log_msg = _("Got joind socket via DNS: {socket_uri}", log=True)[1]
                logger.debug(log_msg)
        if not socket_uri:
            msg = _("Unable to resolve joind address for: {domain_name}")
            msg = msg.format(domain_name=domain)
            raise OTPmeException(msg)

        # Try to get realm/site we will connect to from DNS.
        try:
            dns_result = net.get_otpme_site(domain)
            dns_realm = dns_result['realm']
            dns_site = dns_result['site']
        except Exception:
            dns_site = None
            dns_realm = None

        # Use realm from DNS if none was given.
        if realm is None:
            realm = dns_realm

        # Use site from DNS if none was given.
        if site is None:
            site = dns_site

        if not realm:
            msg = _("Unable to get realm.")
            raise OTPmeException(msg)

        if not site:
            msg = _("Unable to get site.")
            raise OTPmeException(msg)

        # Get username.
        if not username:
            if config.login_user:
                username = config.login_user
            else:
                username = config.system_user()

        # Set args.
        self.realm = realm
        self.site = site
        self.username = username
        self.socket_uri = socket_uri

    def set_password_salt(self, join_response):
        """ Set password hashing salt. """
        password_hash_salt = join_response['password_hash_salt']
        config.set_password_salt(password_hash_salt)

    def gen_site_ca_req(self, key_len):
        """ Create CSR and key for site CA cert. """
        # Generate CSR.
        site_ca_cert_req, site_ca_key = utils.create_csr(self._my_site_ca.path,
                                                country=self._my_site_ca.country,
                                                state=self._my_site_ca.state,
                                                locality=self._my_site_ca.locality,
                                                organization=self._my_site_ca.organization,
                                                ou=self._my_site_ca.ou,
                                                email=self._my_site_ca.email,
                                                key_len=key_len)
        return site_ca_cert_req, site_ca_key

    def gen_host_cert_req(self, key_len=None):
        """ Generate host cert/key. """
        if key_len is None:
            if self.host_type == "host":
                key_len = config.default_host_key_len
            else:
                key_len = config.default_node_key_len
        # Generate CSR.
        host_cert_req, host_key = utils.create_csr(self._my_host.fqdn,
                                                country=self._my_site_ca.country,
                                                state=self._my_site_ca.state,
                                                locality=self._my_site_ca.locality,
                                                organization=self._my_site_ca.organization,
                                                ou=self._my_site_ca.ou,
                                                email=self._my_site_ca.email,
                                                key_len=key_len)
        return host_cert_req, host_key

    def handle_master_node_stuff(self, join_response, site_ca_key,
        host_cert_req, password, conn_kwargs, site_key_len=None,
        site_valid=None):
        """ Handle stuff only to do for master node join. """
        if not self._my_site_ca.cert or not self._my_site_ca.key:
            # Get CA cert from response.
            site_ca_cert = join_response['ca_cert']
            # Make sure CA CRL is empty.
            self._my_site_ca.crl = None
            # Add new cert/key to site CA.
            self._my_site_ca.set_cert(cert=site_ca_cert, key=site_ca_key)
            # Save changes.
            cache.flush()

        # Create site certificate if needed.
        if not self._my_site.cert or not self._my_site.key:
            # Without a value renew_cert() takes the defaults of the
            # config (default_site_key_len, default_site_validity).
            self._my_site.renew_cert(force=True,
                                    key_len=site_key_len,
                                    valid=site_valid,
                                    verify_acls=False)
            # Save changes.
            cache.flush()
            # Update site certificate on remote site.
            log_msg = _("Sending site certificate to joind...", log=True)[1]
            logger.debug(log_msg)
            # Build command.
            #command_args = {}
            #command = f"add_site_cert {self._my_host.fqdn}"
            command = "add_site_cert"
            command_args = {
                            'host_fqdn' : self._my_host.fqdn,
                            'host_type' : self._my_host.type,
                            'site'      : self._my_host.site,
                            }
            # Build request.
            request = {}
            request['command'] = command
            request['host_fqdn'] = self._my_host.fqdn
            request['host_type'] = self._my_host.type
            request['host_name'] = self._my_host.name
            request['site'] = self._my_host.site
            request['cert'] = self._my_site.cert
            # Try to send site certificate.
            status, \
            status_code, \
            join_response = self.send(command,
                                command_args,
                                request,
                                **conn_kwargs)
            if not status:
                msg = _("Sending site certificate failed: {response}")
                msg = msg.format(response=join_response)
                raise OTPmeException(msg)

        # The secrets of our site are made here, not on the site that
        # added it (see Site.gen_site_secrets()).
        self._my_site.acquire_lock(lock_caller="join")
        try:
            self._my_site.gen_site_secrets()
            self._my_site._write()
        finally:
            self._my_site.release_lock(lock_caller="join")
        config.cluster_key = self._my_site.cluster_key

        # Enabling site on master node join.
        if not self._my_site.enabled:
            self._my_site.enable(force=True,
                        verify_acls=False,
                        run_policies=False)

        # Add site objects.
        callback = JobCallback(api_mode=True)
        # A step that fails answers False through callback.error(), which
        # in API mode keeps the message in the job and prints nothing.
        # Without this check the join went on, and the site was left
        # without its admin user, its ACL groups and its scopes.
        if not self._my_site.add_base_objects(callback=callback):
            msg = _("Adding the base objects of the site failed: {error}")
            msg = msg.format(error=callback.job.return_value)
            raise OTPmeException(msg)
        self._my_site.add_base_groups(callback=callback)
        self._my_site.add_per_site_objects(callback=callback)
        # Gen mgmt, SSO and REST fqdn cert/key. Without them the
        # daemons of the node have no cert to start with, e.g. when the
        # site CA has no key: the join stops, like above.
        for gen_cert in (self._my_site.gen_mgmt_cert,
                        self._my_site.gen_sso_cert,
                        self._my_site.gen_rest_cert):
            if not gen_cert(callback=callback):
                msg = _("Creating a certificate of the site failed: {error}")
                msg = msg.format(error=callback.job.return_value)
                raise OTPmeException(msg)

        # Finish node join and create node cert.
        self._my_host.join_realm(verify_acls=False,
                                cert_req=host_cert_req,
                                callback=callback,
                                finish=True)
        # Write objects.
        callback.write_modified_objects()

        # Reload CA after node cert generation.
        self._my_site_ca = backend.get_object(object_type="ca", uuid=self._my_site.ca)

        log_msg = _("Sending CRL to joind...", log=True)[1]
        logger.debug(log_msg)
        # Build command.
        #command_args = {}
        #command = f"add_ca_crl {self._my_host.fqdn}"
        command = "add_ca_crl"
        command_args = {
                        'host_fqdn' : self._my_host.fqdn,
                        'host_type' : self._my_host.type,
                        'site'      : self._my_host.site,
                        }
        # Build request.
        request = {}
        request['command'] = command
        request['host_fqdn'] = self._my_host.fqdn
        request['host_type'] = self._my_host.type
        request['host_name'] = self._my_host.name
        request['site'] = self._my_host.site
        request['crl'] = self._my_site_ca.crl
        # Try to send initial CRL.
        status, \
        status_code, \
        join_response = self.send(command,
                            command_args,
                            request,
                            **conn_kwargs)
        if not status:
            msg = _("Sending CRL failed: {response}")
            msg = msg.format(response=join_response)
            raise OTPmeException(msg)

        # Make sure master node is ready.
        config.touch_node_sync_file()

        return self._my_host.cert

    def process_objects(self, join_response):
        """ Add base objects etc.. """
        # Get base objects from response.
        object_configs = join_response['object_configs']

        add_list = {}
        add_order = config.object_add_order

        # Add empty list to add_list dict for each object type.
        for i in add_order: add_list[i] = {}

        msg, log_msg = _("Processing base objects from joind...", log=True)
        message(msg)
        logger.debug(log_msg)
        # Build list with objects to add grouped by object type.
        for x in object_configs:
            object_id = oid.get(object_id=x)
            object_type = object_id.object_type
            add_list[object_type][object_id.full_oid] = object_id

        # Add base objects.
        my_uuid = None
        site_certs = []
        #site_oid = oid.get(object_type="site", realm=self.realm, name=self.site)
        for object_type in add_order:
            for x in sorted(add_list[object_type]):
                object_id = add_list[object_type][x]
                object_config = object_configs[object_id.full_oid]
                log_msg = _("Adding object: {object_id}", log=True)[1]
                log_msg = log_msg.format(object_id=object_id)
                logger.debug(log_msg)
                # Write object to backend.
                try:
                    backend.write_config(object_id=object_id,
                                    full_data_update=True,
                                    full_index_update=True,
                                    full_acl_update=True,
                                    full_ldif_update=True,
                                    object_config=object_config)
                except Exception as e:
                    config.raise_exception()
                    msg = _("Joining {host_type} failed: Error adding object {obj_id}: {error}")
                    msg = msg.format(host_type=self.host_type, obj_id=object_id, error=e)
                    raise OTPmeException(msg) from e
                # Update signers cache.
                if object_type == "user":
                    x_user = backend.get_object(object_type="user",
                                                object_id=object_id)
                    if x_user.sign_public_key:
                        try:
                            sign_key_cache.add_cache(object_id, x_user.sign_public_key)
                        except Exception as e:
                            log_msg = _("Unable to add signer cache: {obj_id}: {error}", log=True)[1]
                            log_msg = log_msg.format(obj_id=object_id, error=e)
                            logger.critical(log_msg)
                # Enable sync and auth for all sites.
                if object_type == "site":
                    x_site = backend.get_object(object_type="site",
                                                object_id=object_id)
                    if not x_site.sync_enabled:
                        try:
                            x_site.enable_sync(force=True, verify_acls=False)
                        except Exception as e:
                            log_msg = _("Error enabling sync with site: {site}: {error}", log=True)[1]
                            log_msg = log_msg.format(site=x_site, error=e)
                            logger.warning(log_msg)
                    if not x_site.auth_enabled:
                        try:
                            x_site.enable_auth(force=True, verify_acls=False)
                        except Exception as e:
                            log_msg = _("Error enabling auth of site: {site}: {error}", log=True)[1]
                            log_msg = log_msg.format(site=x_site, error=e)
                            logger.warning(log_msg)
                    site_certs.append({
                                    'name'  : x_site.name,
                                    'realm' : x_site.realm,
                                    'cert'  : x_site.cert,
                                })

                if object_type == self.host_type:
                    object_name = object_id.name
                    #object_realm = object_id.realm
                    #object_site = object_id.site
                    #object_fqdn = f"{object_name}.
                    #                            object_site,
                    #                            object_realm)
                    # FIXME: we should add an option "--ignore-fqdn" and check for full FQDN if not given!!
                    #if object_fqdn == self.host_fqdn:
                    if object_name == self.host_name:
                        my_uuid = object_config['UUID']
        if not my_uuid:
            msg = _("Join response is missing {host_type} object.")
            msg = msg.format(host_type=self.host_type)
            raise OTPmeException(msg)

        log_msg = _("Writing {host_type} UUID to file: {uuid_file}", log=True)[1]
        log_msg = log_msg.format(host_type=self.host_type, uuid_file=config.uuid_file)
        logger.debug(log_msg)
        try:
            fd = open(config.uuid_file, "w")
            fd.write(my_uuid)
            fd.close()
        except Exception as e:
            msg = _("Error writing UUID file: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        # And whether we are a host or a node, for those who may not read
        # our object (see host.load_data()).
        try:
            host.write_host_type(self.host_type)
        except Exception as e:
            msg = _("Error writing host type file: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e
        # Return site certs to write to ssl dir.
        return site_certs


    def send_join_request(self, force, conn_kwargs):
        """ Send initial join request. """
        msg = _("Trying to join")
        if self.realm and self.site:
            msg = f"{msg} {self.realm}/{self.site}"
        else:
            msg = f"{msg} ({self.socket_uri})"
        message(msg)

        # Build join request.
        join_request = {}
        join_request['site'] = self.site
        join_request['unit'] = self.unit
        join_request['force'] = force
        join_request['command'] = "join"
        join_request['host_type'] = self.host_type
        join_request['host_name'] = self.host_name
        join_request['host_fqdn'] = self.host_fqdn
        # What our code reads: the objects we get are taken down to it.
        join_request['config_versions'] = config.get_config_versions()

        # Build join command.
        command_args = {}
        command_args['site'] = self.site
        command_args['host_type'] = self.host_type
        #command = f"join {self.host_fqdn}"
        command_args['host_fqdn'] = self.host_fqdn
        command = "join"

        log_msg = _("Sending realm join request...", log=True)[1]
        logger.debug(log_msg)
        # Send join command.
        status, \
        status_code, \
        join_response = self.send(command,
                            command_args,
                            join_request,
                            **conn_kwargs)
        if not status:
            msg = _("Joining {host_type} failed (join request): {response}")
            msg = msg.format(host_type=self.host_type, response=join_response)
            raise OTPmeException(msg)

        return join_response

    def send_final_join_request(self, force, conn_kwargs, fotp=None,
        host_cert=None, host_cert_req=None, site_ca_cert_req=None,
        site_ca_valid=None):
        """ Send final join request. """
        # Build finish join request.
        join_request = {}
        join_request['site'] = self.site
        join_request['unit'] = self.unit
        join_request['force'] = force
        join_request['finish'] = True
        join_request['command'] = "join"
        join_request['host_type'] = self.host_type
        join_request['host_name'] = self.host_name
        join_request['host_fqdn'] = self.host_fqdn
        # Add FOTP to finalize join process.
        join_request['fotp'] = fotp
        # Add site CA CSR to request.
        join_request['site_cert_req'] = site_ca_cert_req
        # Days the CA certificate is to be valid, None for the default
        # of joind.
        join_request['site_ca_valid'] = site_ca_valid
        join_request['host_cert'] = host_cert
        join_request['host_cert_req'] = host_cert_req
        # Add host auth key (public).
        join_request['host_public_key'] = self._my_host.public_key
        # What our code reads, see send_join_request().
        join_request['config_versions'] = config.get_config_versions()

        # Build join command.
        command_args = {}
        command_args['site'] = self.site
        command_args['host_type'] = self.host_type
        #command = f"join {self.host_fqdn}"
        command_args['host_fqdn'] = self.host_fqdn
        command = "join"
        log_msg = _("Sending final realm join request...", log=True)[1]
        logger.debug(log_msg)
        # Try to finalize realm join.
        status, \
        status_code, \
        join_response = self.send(command,
                            command_args,
                            join_request,
                            **conn_kwargs)
        if not status:
            msg = _("Joining {host_type} failed (final join request): {response}")
            msg = msg.format(host_type=self.host_type, response=join_response)
            raise OTPmeException(msg)

        return join_response

    def join_realm(self, domain=None, realm=None, site=None, host_type="host",
        host_fqdn=None, host_name=None, username=None, password=None,
        jotp=None, socket_uri=None,
        host_key_len=None, ca_key_len=None, site_key_len=None, ca_valid=None,
        site_valid=None, unit=None, force=False, trust_site_cert=False,
        no_daemon_start=False, check_site_cert=None, fingerprint_digest=None,
        create_db_indexes=False):
        """ Join this node/host to realm.

        <host_key_len> is the key of the certificate of this host or
        node. The first node of a site makes the CA of the site and the
        site certificate as well: <ca_key_len>/<ca_valid> and
        <site_key_len>/<site_valid> are for those, the way "otpme-realm
        init" takes them. Without a value the defaults of the config
        are taken. The parent CA signs the site CA, so <ca_valid> goes
        to joind with the CSR.

        <host_name> is the name of the host or node object, without it
        the hostname of the system.
        """
        if jotp is not None:
            if not isinstance(jotp, str):
                msg = _("JOTP needs to be of type str().")
                raise OTPmeException(msg)
            self.jotp_join = True

        # Set realm join mode.
        config.realm_join = True
        config.use_backend = True
        # Set current action.
        self._current_action = "join"
        # Set host type.
        self.host_type = host_type
        # Set to be checked in transaction.
        config.host_data['type'] = host_type

        # Check host status.
        if config.uuid:
            init_otpme()
            my_host = backend.get_object(object_type=self.host_type, uuid=config.uuid)
            if my_host:
                msg = _("Host is already a realm member.")
                raise OTPmeException(msg)

        # Generate AES master key. With --stdin-pass and a JOTP the line
        # read from stdin is the new master password, as for realm init:
        # nothing else asks for a password then. Without a JOTP the user
        # logs in, and the client takes that line as the password of the
        # user (askpass), which must not become the master password too.
        master_pass = None
        if jotp and config.read_stdin_pass:
            master_pass = config.stdin_pass
        try:
            config.gen_master_key(skip_if_exists=True,
                                master_pass=master_pass)
        except Exception as e:
            msg = _("Error generating master key: {error}")
            msg = msg.format(error=e)
            raise OTPmeException(msg) from e

        # Initialize backend (e.g. set file permissions)
        backend.init(init_file_dir_perms=True)

        # Get host FQDN if none was given.
        if not host_fqdn:
            host_fqdn = net.get_host_fqdn()

        # Another name than that of the system.
        if host_name:
            host_fqdn = rename_fqdn(host_fqdn, host_name)

        # Get hostname from FQDN
        self.host_name = host_fqdn.split(".")[0]
        self.host_fqdn = host_fqdn

        # Complete and set arguments.
        self.complete_args(realm=realm,
                        site=site,
                        host_fqdn=host_fqdn,
                        domain=domain,
                        username=username,
                        socket_uri=socket_uri)
        # Args to pass to each send() call.
        conn_kwargs = {}
        conn_kwargs['realm'] = self.realm
        conn_kwargs['site'] = self.site
        conn_kwargs['socket_uri'] = self.socket_uri
        conn_kwargs['trust_site_cert'] = trust_site_cert
        conn_kwargs['check_site_cert'] = check_site_cert
        conn_kwargs['fingerprint_digest'] = fingerprint_digest
        conn_kwargs['username'] = self.username
        conn_kwargs['password'] = password

        if not self.username and not jotp:
            msg = _("Need 'username' or 'jotp' to join realm.")
            raise OTPmeException(msg)

        # The JOTP never goes over the wire: joind knows it is ours when
        # it can decrypt the request with the key derived from it.
        if jotp:
            # Make sure we encrypt communication from now on.
            self.encrypt_session = True
            # Set hash type to derive session key from JOTP
            self.otp_hash_type = config.join_jotp_hash_type
            # Get encryption key from JOTP.
            x = self.session_enc_algo_mod.derive_key(jotp, hash_type=self.otp_hash_type)
            self.session_key_salt = x['salt']
            self.session_key = x['key']

        # Send initial join request.
        join_response = self.send_join_request(force, conn_kwargs)
        # Get master node join status.
        master_node_join = join_response['master_node_join']
        # Add base objects etc..
        site_certs = self.process_objects(join_response)

        # Init host and load required objects.
        self.init_host()

        # If this is the first node of this site we may need to request a
        # site CA certificate here.
        site_ca_key = None
        site_ca_cert_req = None
        if master_node_join:
            if not self._my_site_ca.cert or not self._my_site_ca.key:
                # Create site CA CSR.
                if ca_key_len is None:
                    ca_key_len = config.default_ca_key_len
                site_ca_cert_req, site_ca_key = self.gen_site_ca_req(ca_key_len)
            config.set_password_salt()
        else:
            self.set_password_salt(join_response)

        # Get host cert/key.
        try:
            host_cert = config.host_data['cert']
        except Exception as e:
            host_cert = None
        try:
            host_key = config.host_data['key']
        except Exception as e:
            host_key = None

        host_cert_req = None
        # Generate new host cert CSR and key if needed.
        if not master_node_join:
            if not host_key:
                host_cert = None
                host_cert_req, host_key = self.gen_host_cert_req(key_len=host_key_len)

        # Generate host auth key.
        host_auth_key = self._my_host.gen_auth_key()

        # Make sure changes get committed.
        self._my_host._cache()
        # Save changes. This must be done before sending final join request
        # go get a newer "last modified" timestamp on peer than on this host.
        cache.flush()

        # Get finish OTP to finish realm join.
        finish_otp = join_response['fotp']
        # Send final join request.
        join_response = self.send_final_join_request(force, conn_kwargs,
                                    site_ca_cert_req=site_ca_cert_req,
                                    site_ca_valid=ca_valid,
                                    host_cert_req=host_cert_req,
                                    host_cert=host_cert,
                                    fotp=finish_otp)

        # Get join message.
        join_message = join_response['message']

        if master_node_join:
            node_cert_req, host_key = self.gen_host_cert_req(key_len=host_key_len)
            host_cert = self.handle_master_node_stuff(join_response,
                                                    site_ca_key,
                                                    node_cert_req,
                                                    password,
                                                    conn_kwargs,
                                                    site_key_len=site_key_len,
                                                    site_valid=site_valid)
            # process_objects() took the site certs before the line above
            # made the certificate of our own site: it had none yet, and
            # the empty one was written to the ssl dir. Without it no
            # connection to syncd works and the site stays offline.
            site_certs = [x for x in site_certs
                        if (x['realm'], x['name']) != (self._my_site.realm, self._my_site.name)]
            site_certs.append({
                            'name'  : self._my_site.name,
                            'realm' : self._my_site.realm,
                            'cert'  : self._my_site.cert,
                        })

        elif host_cert_req:
            host_cert = join_response['host_cert']
            self._my_host.cert = host_cert

        self._my_host.enable(force=True,
                            verify_acls=False)
        self._my_host._write()

        # Mark node as new node.
        if host_type == "node":
            filetools.touch(config.node_joined_file)

        # Update nsscache:
        master_site = self._my_site.get_master_site()
        nsscache.update(config.realm, config.site)
        nsscache.update(config.realm, master_site.name)
        # Enable nsscache symlinks.
        nsscache.enable()

        ## Set site certs.
        #site_certs.append({
        #                'name'  : master_site.name,
        #                'realm' : master_site.realm,
        #                'cert'  : master_site.cert,
        #            })

        # Update host cert/key files. This must be done after nsscache update
        # because we need the users group available via nsswitch.
        host.update_data(host_cert=host_cert,
                        host_key=host_key,
                        host_auth_key=host_auth_key,
                        site_certs=site_certs)
        # The first node made the cert of its site just now. A file that
        # is there is from before (a site added anew under an old name)
        # and would stay pinned: the site would be offline for good.
        if master_node_join:
            owner, group, mode = host.get_file_owner_group(config.ssl_site_cert_file)
            host.write_site_certs([{'name'  : self._my_site.name,
                                    'realm' : self._my_site.realm,
                                    'cert'  : self._my_site.cert}],
                                    True, owner, group, mode)
        host.set_ssl_file_perms()

        # Close all connections.
        connections.close_connections()

        # Start OTPme daemons.
        if not no_daemon_start:
            msg = _("Starting OTPme daemons...")
            message(msg)
            stuff.start_otpme_daemon()

        # Make sure DB indices are created after adding all objects.
        if create_db_indexes:
            _index = config.get_index_module()
            if _index.is_available():
                msg = _("Creating DB indexes...")
                message(msg)
                _index.command("create_db_indices")

        # FIXME: wait for sync of authorized_key (the last sync????) to finish????
        #       - make this an option???

        return join_message

    def leave_realm(self, domain=None, host_type="host", username=None,
        password=None, lotp=None, keep_host=False, keep_data=False,
        keep_cache=None, keep_cert=None, offline=False, socket_uri=None):
        """ Leave realm. """
        if not os.path.exists(config.uuid_file):
            msg = _("Host is not a realm member.")
            raise OTPmeException(msg)

        if lotp is not None:
            if not isinstance(lotp, str):
                msg = _("LOTP needs to be of type str().")
                raise OTPmeException(msg)

        self.host_type = host_type
        self._current_action = "leave"

        # Make sure we use API for all actions when called with offline=True.
        if offline:
            config.use_api = True

        # Check for master node. Only a node can be master.
        if not offline:
            init_otpme()
            if host_type == "node" and config.master_node:
                msg = _("Master node cannot leave realm.")
                raise OTPmeException(msg)

        response = ""
        # Set realm join mode.
        config.realm_join = True
        config.use_backend = True

        # Set default values.
        if keep_data:
            keep_cert = True
            keep_cache = True
        if keep_cert is None:
            keep_cert = False
        if keep_cache is None:
            keep_cache = False

        if not username:
            if config.login_user:
                username = config.login_user
            else:
                username = config.system_user()

        if not offline and (not username and not lotp):
            msg = _("Need 'username' or 'lotp' to leave realm.")
            raise OTPmeException(msg)

        # Stop OTPme agents.
        for pid in stuff.get_pid_by_name("otpme-agent"):
            stuff.kill_pid(pid, kill_timeout=10)

        if not offline:
            # Get hosts FQDN.
            self.host_fqdn = config.host_data['fqdn']
            # Get hostname from FQDN
            self.host_name = self.host_fqdn.split(".")[0]

            # Get realm to leave if no domain was given.
            if not domain:
                domain = config.realm

            # The LOTP never goes over the wire, as the JOTP on join.
            if lotp:
                # Make sure we encrypt communication from now on.
                self.encrypt_session = True
                # Set hash type to derive session key from LOTP
                self.otp_hash_type = config.join_lotp_hash_type
                # Get encryption key from LOTP.
                x = self.session_enc_algo_mod.derive_key(lotp, hash_type=self.otp_hash_type)
                self.session_key_salt = x['salt']
                self.session_key = x['key']

            # Args to pass to each send() call.
            conn_kwargs = {}
            conn_kwargs['lotp'] = lotp
            conn_kwargs['username'] = username
            conn_kwargs['password'] = password
            conn_kwargs['realm'] = config.realm
            conn_kwargs['site'] = config.site

            # Build leave command.
            #command_args = {}
            #command = f"leave {self.host_fqdn}"
            command_args = {'host_fqdn':self.host_fqdn}
            command = "leave"
            # Build request.
            leave_request = {}
            leave_request['command'] = "leave"
            leave_request['host_type'] = self.host_type
            leave_request['host_name'] = self.host_name
            leave_request['host_fqdn'] = self.host_fqdn
            leave_request['keep_cert'] = keep_cert
            leave_request['keep_host'] = keep_host

            log_msg = _("Sending realm leave request...", log=True)[1]
            logger.debug(log_msg)
            # Send leave command.
            status, \
            status_code, \
            response = self.send(command, command_args, leave_request, **conn_kwargs)

            if not status:
                msg = _("Failed to leave realm: {response_msg}")
                msg = msg.format(response_msg=response)
                raise OTPmeException(msg)

        # Close all connections.
        connections.close_connections()

        # Make sure index is stopped.
        _index = config.get_index_module()
        if _index.need_start:
            if _index.status():
                _index.stop()
        # Make sure cache is stopped.
        _cache = config.get_cache_module()
        if _cache.status():
            _cache.stop()

        # Remove realm data.
        remove_files = [
                    config.ssl_ca_file,
                    ]

        # The cache dir only without --keep-cache, see below: it holds
        # the nsscache files that the symlinks in /etc point at.
        remove_dirs = [
                    config.data_dir,
                    config.spool_dir,
                    ]

        if not keep_data:
            if not keep_cache:
                # Remove nsscache symlinks.
                nsscache.disable()
                remove_dirs.append(config.cache_dir)

            if not keep_cert:
                remove_files.append(config.ssl_key_file)
                remove_files.append(config.ssl_cert_file)

            # What a renewal by hostd left (host_cert_renew.py). Kept,
            # the next join would come up with it instead of its own.
            from otpme.lib import host_cert_renew
            renew_paths = host_cert_renew.get_paths()
            remove_files.append(renew_paths['new_cert'])
            remove_files.append(renew_paths['new_key'])

            # The auth key goes with the host: its public key is taken
            # off the host object on leave, so a private key kept here
            # would match nothing.
            remove_files.append(config.host_key_file)

            # A site cert is pinned: a join does not replace one that is
            # there, and the old one fails the preauth of a new realm.
            remove_files += host.get_site_cert_files()

            # Remove data from backend.
            backend.drop()

            for x in remove_files:
                log_msg = _("Removing file: {x}", log=True)[1]
                log_msg = log_msg.format(x=x)
                logger.debug(log_msg)
                if not os.path.exists(x):
                    continue
                try:
                    os.remove(x)
                except Exception as e:
                    msg = _("Error removing file: {error}")
                    msg = msg.format(error=e)
                    raise OTPmeException(msg) from e

            for x in remove_dirs:
                log_msg = _("Removing dir: {x}", log=True)[1]
                log_msg = log_msg.format(x=x)
                logger.debug(log_msg)
                if not os.path.exists(x):
                    continue
                try:
                    shutil.rmtree(x)
                except Exception as e:
                    msg = _("Error removing dir: {error}")
                    msg = msg.format(error=e)
                    raise OTPmeException(msg) from e

        if os.path.exists(config.uuid_file):
            log_msg = _("Removing UUID file: {uuid_file}", log=True)[1]
            log_msg = log_msg.format(uuid_file=config.uuid_file)
            logger.debug(log_msg)
            try:
                os.remove(config.uuid_file)
            except Exception as e:
                msg = _("Error removing UUID file: {error}")
                msg = msg.format(error=e)
                raise OTPmeException(msg) from e

        if os.path.exists(config.host_type_file):
            try:
                os.remove(config.host_type_file)
            except Exception as e:
                msg = _("Error removing host type file: {error}")
                msg = msg.format(error=e)
                raise OTPmeException(msg) from e

        return response

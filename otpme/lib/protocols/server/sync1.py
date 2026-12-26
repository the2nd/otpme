# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import time
import setproctitle

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import oid
from otpme.lib import json
from otpme.lib import stuff
from otpme.lib import config
from otpme.lib import locking
from otpme.lib import backend
from otpme.lib import maintenance
from otpme.lib.humanize import units
from otpme.lib.protocols import status_codes
from otpme.lib.classes.object_config import ObjectConfig
from otpme.lib.protocols.otpme_server import OTPmeServer1
from otpme.lib.classes.data_objects.used_otp import UsedOTP
from otpme.lib.classes.data_objects.token_counter import TokenCounter
from otpme.lib.classes.data_objects.conf_result import ConfResult
from otpme.lib.classes.data_objects.conf_result import CONF_RESULT_STATUS
from otpme.lib.classes.data_objects.conf_result import CONF_RESULT_MAX_AGE
from otpme.lib.classes.data_objects.host_inventory import HostInventory
from otpme.lib.classes.data_objects.host_inventory import get_host_inventory
from otpme.lib.classes.data_objects.os_packages import OsPackages
from otpme.lib.classes.data_objects.os_packages import get_os_packages
from otpme.lib.classes.data_objects.os_packages import is_reference_host
from otpme.lib.confd.inventory import MAX_PACKAGES
from otpme.lib.confd.inventory import MAX_AVAILABLE_PACKAGES
from otpme.lib.confd.inventory import check_inventory
from otpme.lib.confd.inventory import check_available_packages
from otpme.lib.confd.inventory import get_packages_checksum
from otpme.lib.confd.hardware import check_hardware
from otpme.lib.confd.hardware import get_hardware_checksum
from otpme.lib.audit import emit_audit

from otpme.lib.exceptions import *

LOCK_TYPE = "sync.server"
# The object types used on other sites than their own, whose last used
# times their site gets from us (see get_peer_last_used_times()).
PEER_LAST_USED_TYPES = ["user", "token", "host", "device"]
# What we refuse while our site is in maintenance: the object sync.
MAINTENANCE_REFUSED_COMMANDS = [
                            "get_sync_list",
                            "get_sync_list_checksum",
                            "add_sync_list_checksum",
                            "get_object",
                            ]
REGISTER_BEFORE = []
REGISTER_AFTER = ['otpme.lib.protocols.otpme_server']
PROTOCOL_VERSION = "OTPme-sync-1.0"
# How far the sync time of a token counter or used OTP a host sends may
# be ahead of ours, in seconds: clocks differ a little.
MAX_SYNC_TIME_AHEAD = 300

def register():
    config.register_otpme_protocol("syncd", PROTOCOL_VERSION, server=True)
    locking.register_lock_type(LOCK_TYPE, module=__file__)

def get_handout_checksum(sync_config):
    """ The checksum that belongs with a config we are handing out.

    Not the one of the whole object: what goes out is one view of it,
    and the peer compares what the sync list said about that same view.
    get_sync_config() has already put it in, so it is taken from there
    rather than asked for a second time and in another way.
    """
    try:
        return sync_config['SYNC_CHECKSUM']
    except KeyError:
        return None

def get_master_sync_refusal(peer_type, sync_realm, sync_site):
    """ Whether a node is refused the sync of another site, and how.

    Only the master node syncs all sites to a node; a node of a cluster
    with quorum that is not the master refuses. Two cases there:

        - No master node at all: we have quorum and the election has
          not made one yet (switch_master_node()). The peer elected us
          before we did, as it happens when the nodes start at the same
          time. It is to wait: NO_MASTER_NODE.
        - Another node is the master, and the peer asked the wrong one:
          PERMISSION_DENIED, with the name, so the log says where to.

    Returns None, or (status code, response, log message).
    """
    if peer_type != "node":
        return None
    if not config.cluster_status:
        return None
    if sync_realm == config.realm and sync_site == config.site:
        return None
    # Read once: the election may change it while we answer.
    master_node = config.get_master_node()
    try:
        this_node = config.host_data['name']
    except Exception:
        this_node = None
    if master_node is not None and master_node == this_node:
        return None
    if master_node is None:
        response, log_msg = _("No master node yet, election running: {realm}/{site}", log=True)
        response = response.format(realm=sync_realm, site=sync_site)
        log_msg = log_msg.format(realm=sync_realm, site=sync_site)
        return status_codes.NO_MASTER_NODE, response, log_msg
    response, log_msg = _("Permission denied: {realm}/{site}: the master node is {master_node}", log=True)
    response = response.format(realm=sync_realm,
                            site=sync_site,
                            master_node=master_node)
    log_msg = log_msg.format(realm=sync_realm,
                            site=sync_site,
                            master_node=master_node)
    return status_codes.PERMISSION_DENIED, response, log_msg

def add_sync_list_checksum(realm, site, peer_realm, peer_site, checksum,
    object_types=None, sync_time=None):
    """ Write down what the peer says it holds.

    The checksum is the peer's, worked out on its side over the view it
    gets, and it is kept as it arrives. This used to build a sync list
    of its own first and throw it away again -- a walk over every object
    of the site, for nothing, on every sync a peer finished. It would
    have been the wrong list anyway: built without a peer, so over the
    checksums of the whole object rather than of the view that peer is
    served (see backend.get_sync_list()).
    """

    if sync_time is not None:
        sync_map = backend.get_sync_map(realm=realm,
                                        site=site,
                                        peer_realm=peer_realm,
                                        peer_site=peer_site)
        try:
            map_sync_time = sync_map['time']
        except Exception:
            map_sync_time = 0
        if sync_time < map_sync_time:
            response = _("Not updating sync list checksum due to time missmatch.")
            return response

    update_type = "status"
    if checksum != config.SYNCING_STATUS_STRING:
        update_type = "checksum"
    # Update checksum.
    backend.add_sync_map(realm=realm,
                        site=site,
                        peer_realm=peer_realm,
                        peer_site=peer_site,
                        checksum=checksum,
                        object_types=object_types)
    response = _("Updated {update_type} in sync map: {peer_realm}/{peer_site}: {realm}/{site}: {checksum}")
    response = response.format(update_type=update_type,
                            peer_realm=peer_realm,
                            peer_site=peer_site,
                            realm=realm,
                            site=site,
                            checksum=checksum)
    return response

class OTPmeSyncP1(OTPmeServer1):
    """ Class that implements sync server for protocol OTPme-sync-1.0. """
    def __init__(self, **kwargs):
        # Our name.
        self.name = "syncd"
        # The protocol we support.
        self.protocol = PROTOCOL_VERSION
        # Indicates parent class that we need an authenticated host.
        self.require_auth = "host"
        self.require_preauth = True
        # Indicates parent class to require a client certificate.
        self.require_client_cert = True
        # Allow sync between nodes.
        self.require_master_node = False
        # Sync must be possible while master node failover.
        self.require_cluster_status = False
        # Sync parameters of peer.
        self.peer_sync_params = {}
        # Sync list of peer, and the realm and site it is of.
        self.sync_list = None
        self.sync_list_of = None
        # The object config versions the code of the peer reads, as it
        # says them with the command. See get_peer_sync_config().
        self.peer_config_versions = {}
        # What a disabled host or node may still do, on a connection it
        # opens for this alone (see OTPmeServer1.disabled_peer_allowed()):
        # fetch its configuration jobs and report on them. That is how
        # otpme-shell and otpme-deploy reach a host that was switched
        # off, which is often the one somebody has to look at. Whether
        # it may run a job is decided on the host, by the signature, as
        # always. Syncing objects stays refused.
        self.disabled_peer_commands = [
                                    "get_conf_jobs",
                                    "add_conf_result",
                                    "get_host_inventory",
                                    "update_host_inventory",
                                    "get_os_packages",
                                    "update_os_packages",
                                    ]
        # Call parent class init.
        OTPmeServer1.__init__(self, **kwargs)

    def _pre_init(self, *args, **kwargs):
        """ Init protocol handler. """
        # Our PID.
        self.pid = os.getpid()
        # No atfork here: the listen socket does it, in the process forked
        # for the connection or in the worker when it starts. Here it
        # would raise in a worker that serves its connections in threads.

    def get_peer_sync_config(self, o, object_config=None):
        """ The config of an object as it goes out to our peer.

        Taken down to the versions the code of the peer reads, which it
        said with the command (see the dispatch below). None where there
        is no way down: that object is left out for this peer, and said
        in the log, and the rest of the sync goes on. A peer is better
        without one object than handed one it cannot load.
        """
        try:
            return o.get_sync_config(peer=self.peer,
                                    object_config=object_config,
                                    peer_versions=self.peer_config_versions)
        except ConfigDowngradeFailed as e:
            log_msg = _("Not sending object to peer, its code is too old for it: {oid}: {peer}: {error}", log=True)[1]
            log_msg = log_msg.format(oid=o.oid, peer=self.peer.name, error=e)
            self.logger.warning(log_msg)
            return None

    def get_site_objects(self, realm, site, realm_master_node):
        """ Get site object and all its objects needed to start a sync.

        <realm_master_node>: if we were the realm master node when the
        request came, see get_sites_command(). """
        result = backend.search(realm=realm,
                                object_type="site",
                                attribute="name",
                                value=site,
                                return_type="instance")
        if not result:
            return

        site = result[0]

        # Realm master node must not send node from other site its own site.
        if realm_master_node:
            if self.peer.type == "node":
                if site.uuid != config.site_uuid:
                    if site.uuid == self.peer.site_uuid:
                        return

        site_objects = []
        add_realm = True

        # If our peer is from another realm we only need to send our own
        # realm.
        if self.peer.realm_uuid != config.realm_uuid:
            if site.realm_uuid != config.realm_uuid:
                add_realm = False

        # Only realm master nodes must send realm objects to other sites.
        if not realm_master_node:
            if self.peer.site_uuid != config.site_uuid:
                add_realm = False

        if add_realm:
            # Get sites realm object config.
            site_realm = backend.get_object(object_type="realm",
                                            uuid=site.realm_uuid)
            object_config = self.get_peer_sync_config(site_realm)
            if object_config is not None:
                encoded_config = json.encode(object_config, encoding="hex")
                sync_checksum = get_handout_checksum(object_config)
                site_objects.append([site_realm.oid.full_oid, encoded_config, sync_checksum])

        # Get sites object config. Without it there is nothing to start
        # a sync of the site with.
        object_config = self.get_peer_sync_config(site)
        if object_config is None:
            return
        encoded_config = json.encode(object_config, encoding="hex")
        sync_checksum = get_handout_checksum(object_config)
        site_objects.append([site.oid.full_oid, encoded_config, sync_checksum])

        # Get all nodes.
        all_site_nodes = backend.search(object_type="node",
                                        attribute="uuid",
                                        value="*",
                                        realm=site.realm,
                                        site=site.name,
                                        return_type="instance")
        for node in all_site_nodes:
            object_config = self.get_peer_sync_config(node)
            if object_config is None:
                continue
            node_config = json.encode(object_config, encoding="hex")
            # Taken here: the loop below builds other configs over it.
            node_checksum = get_handout_checksum(object_config)
            # Add node units.
            unit_uuid = node.unit_uuid
            while unit_uuid:
                unit = backend.get_object(object_type="unit", uuid=unit_uuid)
                unit_uuid = unit.unit_uuid
                object_config = self.get_peer_sync_config(unit)
                if object_config is None:
                    continue
                encoded_config = json.encode(object_config, encoding="hex")
                sync_checksum = get_handout_checksum(object_config)
                site_objects.append([unit.oid.full_oid, encoded_config, sync_checksum])
            # Add master node config.
            site_objects.append([node.oid.full_oid, node_config, node_checksum])

        # Get all CAs.
        all_site_cas = backend.search(object_type="ca",
                                        attribute="uuid",
                                        value="*",
                                        realm=site.realm,
                                        site=site.name,
                                        return_type="instance")
        for ca in all_site_cas:
            object_config = self.get_peer_sync_config(ca)
            if object_config is None:
                continue
            node_config = json.encode(object_config, encoding="hex")
            # Taken here: the loop below builds other configs over it.
            ca_checksum = get_handout_checksum(object_config)
            # Add ca units.
            unit_uuid = ca.unit_uuid
            while unit_uuid:
                unit = backend.get_object(object_type="unit", uuid=unit_uuid)
                unit_uuid = unit.unit_uuid
                object_config = self.get_peer_sync_config(unit)
                if object_config is None:
                    continue
                encoded_config = json.encode(object_config, encoding="hex")
                sync_checksum = get_handout_checksum(object_config)
                site_objects.append([unit.oid.full_oid, encoded_config, sync_checksum])
            # Add master ca config.
            site_objects.append([ca.oid.full_oid, node_config, ca_checksum])

        return site_objects

    def get_local_token_data(self, token, data_type):
        """ Get local token used objects. """
        if data_type == "otp":
            local_objects = backend.search(object_type="used_otp",
                                        attribute="token_uuid",
                                        value=token.uuid,
                                        return_type="oid")
        if data_type == "counter":
            local_objects = backend.search(object_type="token_counter",
                                            attribute="token_uuid",
                                            value=token.uuid,
                                            return_type="oid")
        return local_objects

    def get_sites_command(self):
        """ Handle get_sites command. """
        offer_all_sites = False
        # Read once for the whole answer: with a failover in between we
        # offered all sites as the realm master node, and then no longer
        # left out the site of the peer.
        realm_master_node = config.realm_master_node
        # Realm master node must offer all sites to any node.
        if realm_master_node:
            offer_all_sites = True

        # Master nodes must offer all sites to its non-master nodes.
        if config.master_node:
            if self.peer.site_uuid == config.site_uuid:
                offer_all_sites = True

        # If the peer node is from an other realm we just have to offer
        # sites from our own realm.
        realm = None
        if self.peer.realm_uuid != config.realm_uuid:
            realm = config.realm

        # Get all sites.
        all_sites = backend.search(realm=realm,
                                object_type="site",
                                attribute="uuid",
                                value="*",
                                return_type="instance")
        if offer_all_sites:
            sync_sites = list(all_sites)
        else:
            own_site = backend.get_object(object_type="site",
                                        uuid=config.site_uuid)
            sync_sites = [own_site]
            for site in all_sites:
                if not site.sub:
                    continue
                if site.sub != own_site.uuid:
                    continue
                sync_sites.append(site)

        object_configs = {}
        for x in sync_sites:
            if not x.enabled:
                # A disabled sub site of ours is still named, with no
                # objects: the realm master node removes a sub site
                # that its parent site does not name any more, and it
                # must not take a disabled one for a deleted one.
                if x.sub and x.sub == config.site_uuid:
                    object_configs[x.oid.full_oid] = []
                continue
            # Get site and its master node to be synced.
            site_objects = self.get_site_objects(realm=x.realm, site=x.name,
                                                realm_master_node=realm_master_node)
            if not site_objects:
                continue
            object_configs[x.oid.full_oid] = site_objects

        return object_configs

    def get_sync_list_command(self, realm, site, object_types,
        skip_list, skip_users, skip_admin, include_templates,
        include_uuids, sync_params):
        """ Handle get sync list command. """
        # Acquire sync lock.
        lock_id = f"sync_objects:{realm}/{site}"
        sync_lock = locking.acquire_lock(lock_type=LOCK_TYPE, lock_id=lock_id)

        # Get sync list checksum.
        try:
            sync_list, \
            sync_list_checksum = backend.get_sync_list(realm=realm,
                                                    site=site,
                                                    object_types=object_types,
                                                    skip_list=skip_list,
                                                    skip_users=skip_users,
                                                    include_templates=include_templates,
                                                    include_uuids=include_uuids,
                                                    skip_admin=skip_admin,
                                                    peer=self.peer,
                                                    quiet=True)
        finally:
            # Release sync lock.
            sync_lock.release_lock()
        self.sync_list = sync_list
        self.sync_list_of = (realm, site)
        # Build response.
        _sync_params = dict(sync_params)
        _sync_params['skip_admin'] = skip_admin
        _sync_params['skip_users'] = skip_users
        _sync_params['skip_list'] = skip_list
        _sync_params['include_uuids'] = include_uuids
        _sync_params['object_types'] = object_types
        _sync_params['include_templates'] = include_templates
        response = {
                    'sync_list'             : sync_list,
                    'sync_params'           : _sync_params,
                    'sync_list_checksum'    : sync_list_checksum,
                    }
        return response

    def add_sync_list_checksum_command(self, realm, site, object_types,
        peer_checksum):
        """ Handle add sync list checksum command. """
        exception = None
        try:
            response = add_sync_list_checksum(realm=realm,
                                        site=site,
                                        peer_realm=self.peer.realm,
                                        peer_site=self.peer.site,
                                        object_types=object_types,
                                        checksum=peer_checksum)
        except Exception as e:
            exception = str(e)

        if exception:
            log_msg = exception
            self.logger.warning(log_msg)
        else:
            log_msg = response
            self.logger.debug(log_msg)
        return response

    def get_last_used_times(self, object_types, realm=None, site=None):
        """ The last used times of the objects of a site, ours by default.

        Only of the objects in the sync list of the peer, which it asks
        for first: of the others it holds no copy (e.g. the realm admin,
        which another site does not get), and their times are none of its
        business.
        """
        if self.sync_list is None or self.sync_list_of != (realm, site):
            response, log_msg = _("Send sync list command first", log=True)
            self.logger.warning(log_msg)
            return False, response
        try:
            response = backend.get_last_used_times(object_types=object_types,
                                                realm=realm,
                                                site=site,
                                                object_ids=self.sync_list)
            status = True
        except Exception as e:
            log_msg = _("Failed to get last used data from backend: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            response = _("Failed to get last used data from backend.")
            status = False
        return status, response

    def get_peer_last_used_times(self):
        """ The last used times we have of the objects of the peer's site.

        A user of another site logs in here, and his site does not see
        it: the time goes to the nodes of this site only. His site asks
        for them with this, so that a user who is used here does not
        count as unused there.

        Only a node of another site of our realm, and only the objects
        of its own site. What it gets is about its objects, and only of
        the types that are used on other sites than their own.
        """
        # The peer is told no more than that; the log says why.
        reason = None
        if self.peer.type != "node":
            reason = _("not a node", log=True)[1]
        elif self.peer.realm != config.realm:
            reason = _("of another realm", log=True)[1]
        elif self.peer.site == config.site:
            reason = _("of our own site, which gets them with the sync of its site", log=True)[1]
        if reason is not None:
            response = _("Permission denied.")
            log_msg = _("Permission denied for last used times: {peer_type} {realm}/{site}/{name}: {reason}", log=True)[1]
            log_msg = log_msg.format(peer_type=self.peer.type,
                                    realm=self.peer.realm,
                                    site=self.peer.site,
                                    name=self.peer.name,
                                    reason=reason)
            self.logger.warning(log_msg)
            return False, response
        try:
            response = backend.get_last_used_times(object_types=PEER_LAST_USED_TYPES,
                                                realm=self.peer.realm,
                                                site=self.peer.site)
            status = True
        except Exception as e:
            log_msg = _("Failed to get last used data from backend: {e}", log=True)[1]
            log_msg = log_msg.format(e=e)
            self.logger.warning(log_msg)
            response = _("Failed to get last used data from backend.")
            status = False
        return status, response

    def get_object_command(self, object_id,
        valid_object_types, remote_checksums=None):
        """ Handle get object command. """
        status = True
        object_type = object_id.object_type
        if not self.sync_list:
            status = False
            response, log_msg = _("Send sync list command first", log=True)
            self.logger.warning(log_msg)
            return status, response
        # Check if a valid object is requested.
        if object_type not in valid_object_types:
            status = False
            response, log_msg = _("Permission denied: {object_id}", log=True)
            response = response.format(object_id=object_id)
            log_msg = log_msg.format(object_id=object_id)
            self.logger.warning(log_msg)
            return status, response
        if object_id not in self.sync_list:
            status = False
            response, log_msg = _("Permission denied: {object_id}", log=True)
            response = response.format(object_id=object_id)
            log_msg = log_msg.format(object_id=object_id)
            self.logger.warning(log_msg)
            return status, response
        if not backend.object_exists(object_id):
            status = status_codes.UNKNOWN_OBJECT
            response, log_msg = _("Unknown object: {object_id}", log=True)
            response = response.format(object_id=object_id)
            log_msg = log_msg.format(object_id=object_id)
            self.logger.warning(log_msg)
            # Hotfix our index.
            backend.index_del(object_id)
            return status, response
        # Read the config once, and do not load an object out of it.
        # What goes out is decided by the class and by the sub type, and
        # the sub type is in the config; loading every object of a site
        # to find that out is what this spends its time and its memory
        # on. Nothing is cached either: a sync touches each object once,
        # so nothing here would ever be read a second time.
        object_config = backend.read_config(object_id)
        o = None
        if object_config:
            o = backend.get_instance_from_oid(object_id,
                                            object_config,
                                            load=False)
        if not o:
            status = status_codes.UNKNOWN_OBJECT
            response, log_msg = _("Unknown object: {object_id}", log=True)
            response = response.format(object_id=object_id)
            log_msg = log_msg.format(object_id=object_id)
            self.logger.warning(log_msg)
            return status, response
        # Get sync object config, as the code of the peer reads it.
        try:
            sync_config = o.get_sync_config(peer=self.peer,
                                            object_config=object_config,
                                            peer_versions=self.peer_config_versions)
        except ConfigDowngradeFailed as e:
            response, log_msg = _("Not sending object to peer, its code is too old for it: {oid}: {peer}: {error}", log=True)
            response = response.format(oid=o.oid, peer=self.peer.name, error=e)
            log_msg = log_msg.format(oid=o.oid, peer=self.peer.name, error=e)
            self.logger.warning(log_msg)
            status = False
            return status, response
        except Exception as e:
            response = _("Failed to get object sync config: {o_oid}: {e}")
            response = response.format(o_oid=o.oid, e=e)
            status = False
            return status, response
        if remote_checksums:
            for attribute in sync_config:
                value = str(sync_config[attribute])
                local_checksum = stuff.gen_md5(value)
                try:
                    remote_checksum = remote_checksums[attribute]
                except Exception:
                    remote_checksum = None
                if attribute != "CHECKSUM" and attribute != "SYNC_CHECKSUM":
                    if remote_checksum == local_checksum:
                        sync_config[attribute] = "USE_LOCAL"
        # Get UUID of parent object this object depends on.
        if o.type in config.tree_object_types:
            # Only the UUID goes out, and it is part of the object; the
            # index says whether the parent is there. Loading the parent
            # for it loaded the owner of every token, and took half of
            # the time a sync of a site spent in here.
            parent_oid = None
            try:
                parent_type, parent_uuid = o.get_parent_uuid()
                if parent_uuid:
                    parent_oid = backend.get_oid(uuid=parent_uuid,
                                                object_type=parent_type)
            except Exception:
                parent_oid = None
            if not parent_oid:
                status = False
                response, log_msg = _("Unable to get parent object of: {o}", log=True)
                response = response.format(o=o)
                log_msg = log_msg.format(o=o)
                self.logger.warning(log_msg)
                return status, response
            sync_config['SYNC_PARENT_OBJECT_UUID'] = parent_uuid

        object_checksum = get_handout_checksum(sync_config)
        response = {'checksum':object_checksum,'object_config':sync_config}
        if o.track_last_used:
            response['last_used'] = o.last_used
        o_size = stuff.get_dict_size(sync_config)
        object_size = units.int2size(o_size)
        log_msg = _("Sending object ({object_size}): {object_id}", log=True)[1]
        log_msg = log_msg.format(object_size=object_size, object_id=object_id)
        self.logger.debug(log_msg)
        return status, response

    def sync_token_data(self, data_type, remote_objects):
        """ Handle sync token data command. """
        sync_otps = False
        sync_counter = False

        if data_type == "otp":
            log_name = "used OTP"
            sync_otps = True
            object_class = UsedOTP
            expected_type = "used_otp"
        elif data_type == "counter":
            log_name = "token counter"
            sync_counter = True
            object_class = TokenCounter
            expected_type = "token_counter"
        else:
             msg = _("Unknown data type: {data_type}")
             msg = msg.format(data_type=data_type)
             raise OTPmeException(msg)

        log_msg = _("Reading {log_name}s", log=True)[1]
        log_msg = log_msg.format(log_name=log_name)
        self.logger.debug(log_msg)
        local_new_objects = []
        local_added_objects = []
        remote_new_objects = {}
        remote_outdated_objects = {}

        if sync_otps:
            local_objects = backend.search(object_type="used_otp",
                                        attribute="uuid",
                                        value="*",
                                        return_type="oid")
        if sync_counter:
            local_objects = backend.search(object_type="token_counter",
                                            attribute="uuid",
                                            value="*",
                                            return_type="oid")
        for x in remote_objects:
            x_oid = oid.get(object_id=x)
            # Reject OIDs whose object type does not match the requested
            # data type so a peer cannot overwrite arbitrary object slots
            # (e.g. push a "user" OID via sync_token_data).
            if x_oid.object_type != expected_type:
                log_msg = _("Rejecting object with unexpected type from peer: {peer_fqdn}: {x_oid} (expected {expected_type})", log=True)[1]
                log_msg = log_msg.format(peer_fqdn=self.peer.fqdn, x_oid=x_oid, expected_type=expected_type)
                self.logger.critical(log_msg)
                continue
            x_config = remote_objects[x]
            # Decrypt object config..
            try:
                x_config = ObjectConfig(x_oid, x_config)
                x_config.decrypt()
                x_config.update_checksums(force=True)
            except Exception as e:
                log_msg = _("Failed to decrypt {log_name} from peer: {peer_fqdn}: {x_oid}", log=True)[1]
                log_msg = log_msg.format(log_name=log_name, peer_fqdn=self.peer.fqdn, x_oid=x_oid)
                self.logger.critical(log_msg)
                continue
            try:
                x_object = object_class(object_id=x_oid,
                                    object_config=x_config)
                x_object._load()
            except Exception as e:
                log_msg = _("Failed to load token counter: {x_oid}: {e}", log=True)[1]
                log_msg = log_msg.format(x_oid=x_oid, e=e)
                self.logger.critical(log_msg)
                continue
            # Handle remote outdated objects.
            remote_outdated_objects[x_oid.full_oid] = None
            # Make sure we got a valid token counter.
            if sync_counter:
                try:
                    int(x_object.counter)
                except Exception as e:
                    log_msg = _("Got invalid token counter from peer: {fqdn}: {oid}: {error}", log=True)[1]
                    log_msg = log_msg.format(fqdn=self.peer.fqdn, oid=x_oid, error=e)
                    self.logger.critical(log_msg)
                    continue
            # Make sure we got a valid OTP hash.
            if sync_otps:
                try:
                    if x_object.object_hash != x_oid.object_hash:
                        msg = (_("Got wrong OTP hash."))
                        raise OTPmeException(msg)
                except Exception as e:
                    log_msg = _("Got invalid OTP hash from peer: {fqdn}: {oid}", log=True)[1]
                    log_msg = log_msg.format(fqdn=self.peer.fqdn, oid=x_oid)
                    self.logger.critical(log_msg)
                    continue

            if x_oid in local_objects:
                continue

            # Write object to backend.
            try:
                backend.write_config(x_oid, instance=x_object, cluster=True)
                local_added_objects.append(x_oid)
            except Exception as e:
                log_msg = _("Error writing config: {oid}: {error}", log=True)[1]
                log_msg = log_msg.format(oid=x_oid, error=e)
                self.logger.critical(log_msg)

            # Get token.
            result = backend.search(object_type="token",
                                    attribute="uuid",
                                    value=x_object.token_uuid,
                                    return_type="instance")
            if not result:
                continue
            token = result[0]

            # Remove outdated objects.
            if sync_otps:
                # Call is_used_otp() with dummy OTP to get expired
                # OTPs removed.
                token.is_used_otp(otp="xxx")
            if sync_counter:
                # Call get_token_counter() with to get old counters
                # removed.
                token.get_token_counter()

        # Reload local objects after removing outdated objects.
        if sync_otps:
            local_objects = backend.search(object_type="used_otp",
                                        attribute="uuid",
                                        value="*",
                                        return_type="oid")
        if sync_counter:
            local_objects = backend.search(object_type="token_counter",
                                            attribute="uuid",
                                            value="*",
                                            return_type="oid")
        status = True
        for x_oid in local_objects:
            # Handle list of outdated objects.
            if x_oid.full_oid in remote_outdated_objects:
                remote_outdated_objects.pop(x_oid.full_oid)
            if x_oid in local_added_objects:
                local_new_objects.append(x_oid)
            if x_oid in remote_objects:
                continue
            # Get object config.
            x_config = backend.read_config(x_oid)
            if not x_config:
                log_msg = _("Missing object: {oid}: Broken index?", log=True)[1]
                log_msg = log_msg.format(oid=x_oid)
                self.logger.warning(log_msg)
                continue
            # Encrypt object config.
            x_config = ObjectConfig(object_id=x_oid,
                                    object_config=x_config,
                                    encrypted=False)
            remote_new_objects[x_oid.full_oid] = x_config.copy()

        object_count = len(remote_new_objects)
        if object_count > 0:
            log_method = self.logger.info
        else:
            log_method = self.logger.debug
        log_msg = _("Sending {count} {name}s", log=True)[1]
        log_msg = log_msg.format(count=object_count, name=log_name)
        log_method(log_msg)

        object_count = len(local_new_objects)
        if object_count > 0:
            log_method = self.logger.info
        else:
            log_method = self.logger.debug
        log_msg = _("Added {count} {name}s", log=True)[1]
        log_msg = log_msg.format(count=object_count, name=log_name)
        log_method(log_msg)

        # Build response.
        response = {
                'new_objects'       : remote_new_objects,
                'outdated_objects'  : remote_outdated_objects,
                }
        return status, response

    def get_conf_jobs(self, known_jobs):
        """ The configuration management jobs for the asking host.

        Only jobs that name this host, only those it does not know about
        already -- it ran them, or it refused them and said so -- and
        only those that are not past their expiry. Whether the host may
        run one is not decided here but on the host, by the signature.
        """
        if not isinstance(known_jobs, list):
            known_jobs = []
        try:
            jobs = backend.search(object_type="conf_job",
                                attribute="target_host",
                                value=self.peer.uuid,
                                return_type="instance")
        except Exception as e:
            log_msg = _("Failed to search jobs of host '{host}': {e}", log=True)[1]
            log_msg = log_msg.format(host=self.peer.fqdn, e=e)
            self.logger.critical(log_msg)
            return False, "SYNC_FAILED_TO_GET_JOBS"
        # What this host already did with a job. Its own list of known
        # jobs lives in its spool directory, and that is gone after a
        # rejoin -- it would then do everything again. A result of ours
        # is the one thing a lost spool cannot take away.
        #
        # A run that happened is over, whether it worked or not: a
        # failed sw_mgmt install must not install again by itself. A
        # refusal is not a run -- the host looked at the job and said
        # no -- and it has to be able to come back, because that is how
        # a job runs after all once its signer is added.
        try:
            host_results = backend.search(object_type="conf_result",
                                        attribute="host_uuid",
                                        value=self.peer.uuid,
                                        return_type="instance")
        except Exception as e:
            log_msg = _("Failed to search job results of host '{host}': {e}", log=True)[1]
            log_msg = log_msg.format(host=self.peer.fqdn, e=e)
            self.logger.warning(log_msg)
            host_results = []
        done_jobs = []
        for x_result in host_results:
            if x_result.status == "refused":
                continue
            done_jobs.append(x_result.job_uuid)

        host_jobs = []
        for job in jobs:
            if job.uuid in known_jobs:
                continue
            if job.uuid in done_jobs:
                continue
            if job.is_expired():
                continue
            if job.is_cancelled():
                # Taken back: a host that has not run it never will.
                continue
            # copy(): what an object config holds is an incremental dict
            # or list, and neither goes through JSON.
            host_jobs.append({
                        'uuid'      : job.uuid,
                        'job_type'  : job.job_type,
                        'action'    : job.action,
                        'args'      : job.args.copy(),
                        'targets'   : job.targets.copy(),
                        'created'   : job.created,
                        'expiry'    : job.expiry,
                        'signature' : job.signature,
                    })
        log_msg = _("Sending {count} job(s) to host: {host}", log=True)[1]
        log_msg = log_msg.format(count=len(host_jobs), host=self.peer.fqdn)
        self.logger.debug(log_msg)
        return True, {'jobs':host_jobs}

    def add_conf_result(self, result):
        """ Take the result of a job from the host that ran it.

        A host may only report about itself and only about a job that
        names it. Sending a result again overwrites the one before: the
        result of a job and a host is one object, so a host whose answer
        got lost on the way does not pile up. """
        try:
            job_uuid = result['job_uuid']
            job_type = result['job_type']
            action = result['action']
            status = result['status']
            started = result['started']
            finished = result['finished']
        except (TypeError, KeyError) as e:
            log_msg = _("Job result from host '{peer_fqdn}' misses attributes: {e}", log=True)[1]
            log_msg = log_msg.format(peer_fqdn=self.peer.fqdn, e=e)
            self.logger.warning(log_msg)
            return False, "SYNC_INCOMPLETE_COMMAND"
        if status not in CONF_RESULT_STATUS:
            log_msg = _("Job result with unknown status: {status}", log=True)[1]
            log_msg = log_msg.format(status=status)
            self.logger.warning(log_msg)
            return False, "SYNC_INVALID_JOB_RESULT"
        job_oid = oid.get(object_type="conf_job",
                        realm=config.realm,
                        site=config.site,
                        uuid=job_uuid)
        job = backend.get_object(object_type="conf_job", object_id=job_oid)
        if job is None:
            log_msg = _("Job result for unknown job: {job_uuid}", log=True)[1]
            log_msg = log_msg.format(job_uuid=job_uuid)
            self.logger.warning(log_msg)
            return False, "SYNC_UNKNOWN_JOB"
        if self.peer.uuid not in job.targets:
            log_msg = _("Host '{host}' reports about a job it was not given: {job_uuid}", log=True)[1]
            log_msg = log_msg.format(host=self.peer.fqdn, job_uuid=job_uuid)
            self.logger.warning(log_msg)
            return False, "SYNC_UNKNOWN_JOB"
        conf_result = ConfResult(realm=config.realm,
                                site=config.site,
                                job_uuid=job_uuid,
                                host_uuid=self.peer.uuid)
        exists = conf_result.exists()
        conf_result.job_type = job_type
        conf_result.action = action
        conf_result.status = status
        conf_result.exit_code = result.get('exit_code')
        conf_result.output = result.get('output')
        conf_result.output_truncated = bool(result.get('output_truncated'))
        conf_result.log_path = result.get('log_path')
        conf_result.log_size = result.get('log_size')
        conf_result.started = started
        conf_result.finished = finished
        conf_result.expiry = time.time() + CONF_RESULT_MAX_AGE
        try:
            if exists:
                # add() is what writes the index, so a result that goes
                # from failed to ok would keep saying failed -- and
                # get_conf_jobs() asks the index.
                conf_result.update_index('job_result_status', status)
                conf_result._write()
            else:
                conf_result.add()
        except Exception as e:
            log_msg = _("Failed to add job result: {job_uuid}: {e}", log=True)[1]
            log_msg = log_msg.format(job_uuid=job_uuid, e=e)
            self.logger.critical(log_msg)
            return False, "SYNC_FAILED_TO_ADD_JOB_RESULT"
        # What became of an instruction to run something on somebody
        # else's machine belongs in the audit log next to who asked for
        # it (see deploy.audit_job()). The actor is the host: it reports
        # about itself, nobody is logged in here. The token the job was
        # made with goes in as well, so a result can be read back to the
        # order without looking the job up.
        #
        # Imported here and not at the top: deploy registers commands of
        # its own, and pulling it in while this module loads would move
        # that registration.
        from otpme.lib.deploy import get_job_token
        emit_audit("Deploy", "job_result",
                level='info' if status == "ok" else 'warning',
                actor=self.peer.fqdn,
                job=job_uuid,
                job_type=job_type,
                action=action,
                status=status,
                exit_code=conf_result.exit_code,
                ordered_by=get_job_token(job))
        log_msg = _("Got job result from host '{host}': {job_uuid}: {status}", log=True)[1]
        log_msg = log_msg.format(host=self.peer.fqdn,
                                job_uuid=job_uuid,
                                status=status)
        self.logger.info(log_msg)
        return True, {'status':True}

    def handle_cert_renew(self, command, command_args):
        """ A host renews its certificate, see host_cert_renew.py.

        Only a host of our own site: the CA of the site signs it. The
        host is the one the connection authenticated, it renews nothing
        but its own certificate. """
        from otpme.lib import host_cert_renew
        from otpme.lib.host_cert_renew import CertRenewRefused
        if self.peer.type != "host":
            return False, "SYNC_PERMISSION_DENIED"
        if self.peer.realm_uuid != config.realm_uuid:
            return False, "SYNC_PERMISSION_DENIED"
        if self.peer.site_uuid != config.site_uuid:
            return False, "SYNC_PERMISSION_DENIED"
        host = backend.get_object(object_type="host", uuid=self.peer.uuid)
        if not host:
            return False, "SYNC_UNKNOWN_HOST"

        if command == "get_cert_renew":
            return True, host.get_cert_renew_status()

        callback = config.get_callback()
        try:
            if command == "renew_cert":
                cert_req = command_args.get('cert_req')
                if not isinstance(cert_req, str):
                    raise CertRenewRefused(host_cert_renew.CERT_REQUEST_INVALID)
                response = host.request_renew_cert(cert_req=cert_req,
                                                callback=callback)
                event = "request"
            else:
                # The certificate of this connection, not one the host
                # names: that it can open one with it is the point.
                peer_cert = (self.peer_cert or {}).get('pem')
                if not peer_cert:
                    raise CertRenewRefused(host_cert_renew.CERT_UNKNOWN)
                if isinstance(peer_cert, bytes):
                    peer_cert = peer_cert.decode()
                response = host.confirm_renew_cert(cert=peer_cert,
                                                callback=callback)
                event = "confirm"
            if callback.write_modified_objects() is False:
                raise CertRenewRefused(host_cert_renew.CERT_RENEW_FAILED)
        except CertRenewRefused as e:
            log_msg = _("Host certificate renewal refused: {host}: {code}", log=True)[1]
            log_msg = log_msg.format(host=self.peer.fqdn, code=e.code)
            self.logger.warning(log_msg)
            return False, e.code
        except Exception as e:
            log_msg = _("Host certificate renewal failed: {host}: {error}", log=True)[1]
            log_msg = log_msg.format(host=self.peer.fqdn, error=e)
            self.logger.critical(log_msg, exc_info=True)
            return False, host_cert_renew.CERT_RENEW_FAILED
        finally:
            callback.release_cache_locks()
        emit_audit("HostCert", event, actor=self.peer.fqdn)
        return True, response

    def peer_may_report_inventory(self):
        """ Whether the peer may keep its inventory with us.

        A host or node of our own site always may: that is where an
        inventory went before there was a choice.

        A host of another site of our realm may when our site says so,
        in inventory_trusts. The host saying where it wants to report
        (inventory_site) is not enough: a site has to agree to keep the
        packages and the hardware of machines it does not own.

        Another realm never: an inventory is kept per realm, and a peer
        of another realm is not one of ours to begin with.
        """
        if self.peer.type not in ("host", "node"):
            return False
        if self.peer.realm != config.realm:
            return False
        if self.peer.site == config.site:
            return True
        own_site = backend.get_object(object_type="site",
                                    uuid=config.site_uuid)
        if not own_site:
            return False
        try:
            trusts = own_site.get_config_parameter("inventory_trusts",
                                                apply_getter=False)
        except Exception:
            trusts = None
        if not trusts:
            return False
        peer_site = backend.get_object(object_type="site",
                                    realm=self.peer.realm,
                                    name=self.peer.site)
        if not peer_site:
            return False
        return peer_site.uuid in trusts

    def get_host_inventory(self, packages_checksum, hardware_checksum=None):
        """ What we know about the asking host: its system, and its
        packages if they differ from what it has.

        The host sends the checksum of its packages. Only when ours is
        another do we send the whole list, so the host can work out the
        difference and send just that (see update_host_inventory()).

        The hardware takes no such round: it is a dozen values, so the
        answer only says whether ours is the same, and the host sends
        all of it again when it is not. """
        if not self.peer_may_report_inventory():
            return False, "SYNC_PERMISSION_DENIED"
        # Asked again although we have the peer: it may have been
        # deleted while this connection was up.
        if not backend.get_object(uuid=self.peer.uuid):
            return False, "SYNC_UNKNOWN_HOST"
        inventory = get_host_inventory(self.peer.uuid)
        packages = {}
        hardware = {}
        os_name = None
        os_version = None
        arch = None
        kernel = None
        reboot_required = None
        otpme_version = None
        cert_valid_from = None
        cert_valid_until = None
        if inventory:
            packages = inventory.packages
            hardware = inventory.hardware
            os_name = inventory.os
            os_version = inventory.os_version
            arch = inventory.arch
            kernel = inventory.kernel
            reboot_required = inventory.reboot_required
            otpme_version = inventory.otpme_version
            cert_valid_from = inventory.cert_valid_from
            cert_valid_until = inventory.cert_valid_until
        checksum = get_packages_checksum(packages)
        response = {
                    'os'                : os_name,
                    'os_version'        : os_version,
                    'arch'              : arch,
                    'kernel'            : kernel,
                    'reboot_required'   : reboot_required,
                    'otpme_version'     : otpme_version,
                    'cert_valid_from'   : cert_valid_from,
                    'cert_valid_until'  : cert_valid_until,
                    'packages_checksum' : checksum,
                    'packages'          : None,
                    'hardware_checksum' : get_hardware_checksum(hardware),
                    # Whether it is to report what its system offers
                    # as well. We say so, because our site says who
                    # is one (reference_hosts, see os_packages.py).
                    'reference_host'    : is_reference_host(self.peer.uuid),
                    }
        if checksum != packages_checksum:
            response['packages'] = packages
        return True, response

    def update_host_inventory(self, os_name, os_version,
        set_packages, del_packages, hardware=None, kernel=None,
        reboot_required=None, otpme_version=None, arch=None,
        cert_valid_from=None, cert_valid_until=None):
        """ Take what the asking host reports about itself.

        All of it goes to the inventory of the host and none of it to
        the host object: the system it runs is what it reported, like
        its packages and its hardware, and an inventory has to stand on
        its own. See host_inventory.py. """
        if not self.peer_may_report_inventory():
            return False, "SYNC_PERMISSION_DENIED"
        if set_packages is None:
            set_packages = {}
        if del_packages is None:
            del_packages = []
        try:
            check_inventory(os_name=os_name,
                            os_version=os_version,
                            arch=arch,
                            kernel=kernel,
                            reboot_required=reboot_required,
                            otpme_version=otpme_version,
                            set_packages=set_packages,
                            del_packages=del_packages,
                            cert_valid_from=cert_valid_from,
                            cert_valid_until=cert_valid_until)
            # What is not a field of an inventory is dropped here, so a
            # host cannot fill the index with names of its own.
            if hardware is not None:
                hardware = check_hardware(hardware)
        except Exception as e:
            log_msg = _("Invalid inventory from host '{host}': {e}", log=True)[1]
            log_msg = log_msg.format(host=self.peer.fqdn, e=e)
            self.logger.warning(log_msg)
            return False, "SYNC_INVALID_INVENTORY"
        nothing_to_do = not set_packages and not del_packages
        if nothing_to_do and hardware is None:
            if os_name is None and os_version is None and kernel is None \
            and reboot_required is None and otpme_version is None \
            and arch is None and cert_valid_from is None \
            and cert_valid_until is None:
                return True, {'status':True}
        if not backend.get_object(uuid=self.peer.uuid):
            return False, "SYNC_UNKNOWN_HOST"
        inventory = get_host_inventory(self.peer.uuid)
        exists = True
        if not inventory:
            exists = False
            inventory = HostInventory(realm=config.realm,
                                    site=config.site,
                                    host_uuid=self.peer.uuid)
        os_changed = inventory.update_os(os_name=os_name,
                                        os_version=os_version,
                                        arch=arch,
                                        kernel=kernel,
                                        reboot_required=reboot_required,
                                        otpme_version=otpme_version)
        cert_changed = inventory.update_cert(valid_from=cert_valid_from,
                                            valid_until=cert_valid_until)
        if nothing_to_do and hardware is None \
        and not os_changed and not cert_changed:
            return True, {'status':True}
        packages_count = len(inventory.packages) + len(set_packages)
        if packages_count > MAX_PACKAGES:
            log_msg = _("Host '{host}' reports too many packages.", log=True)[1]
            log_msg = log_msg.format(host=self.peer.fqdn)
            self.logger.warning(log_msg)
            return False, "SYNC_INVALID_INVENTORY"
        if set_packages or del_packages:
            inventory.update_packages(set_packages=set_packages,
                                    del_packages=del_packages)
        if hardware is not None:
            inventory.update_hardware(hardware)
        try:
            if exists:
                inventory._write()
            else:
                inventory.add()
        except Exception as e:
            log_msg = _("Failed to update inventory of host '{host}': {e}", log=True)[1]
            log_msg = log_msg.format(host=self.peer.fqdn, e=e)
            self.logger.critical(log_msg)
            return False, "SYNC_FAILED_TO_UPDATE_INVENTORY"
        log_msg = _("Updated inventory of host '{host}': {set_count} new or changed, {del_count} removed package(s).", log=True)[1]
        log_msg = log_msg.format(host=self.peer.fqdn,
                                set_count=len(set_packages),
                                del_count=len(del_packages))
        self.logger.info(log_msg)
        return True, {'status':True}

    def check_os_packages_peer(self, os_version, arch):
        """ Whether the peer may report the packages of <os_version> and
        <arch>: a host that may report its inventory here, that our site
        names in reference_hosts, and whose inventory says it runs that
        system. Answers the error, or None. """
        if not self.peer_may_report_inventory():
            return "SYNC_PERMISSION_DENIED"
        if not backend.get_object(uuid=self.peer.uuid):
            return "SYNC_UNKNOWN_HOST"
        if not is_reference_host(self.peer.uuid):
            return "SYNC_PERMISSION_DENIED"
        # Only for the system it runs. Its inventory comes first in the
        # same round (see daemon/confd.py), so a host without one has
        # not reported anything yet.
        inventory = get_host_inventory(self.peer.uuid)
        if not inventory:
            return "SYNC_UNKNOWN_HOST"
        if inventory.os_version != os_version or inventory.arch != arch:
            log_msg = _("Reference host '{host}' reports packages of another system: {os_version}/{arch}", log=True)[1]
            log_msg = log_msg.format(host=self.peer.fqdn,
                                    os_version=os_version,
                                    arch=arch)
            self.logger.warning(log_msg)
            return "SYNC_INVALID_INVENTORY"
        return None

    def get_os_packages(self, os_version, arch, packages_checksum):
        """ What we hold of the packages a system offers, for the
        reference host that reports them (see os_packages.py).

        Like get_host_inventory(): the whole list only when the
        checksum the host sends is not ours. And when another reference
        host keeps the object, only its name, so the host knows it has
        nothing to send. """
        try:
            check_available_packages(os_version, arch, {}, [])
        except Exception:
            return False, "SYNC_INVALID_INVENTORY"
        error = self.check_os_packages_peer(os_version, arch)
        if error:
            return False, error
        os_packages = get_os_packages(os_version, arch)
        packages = {}
        if os_packages:
            holder = os_packages.held_by_other(self.peer.uuid)
            if holder:
                return True, {'held_by': holder.name}
            packages = os_packages.packages
        checksum = get_packages_checksum(packages)
        response = {
                    'held_by'           : None,
                    'packages_checksum' : checksum,
                    'packages'          : None,
                    }
        if checksum != packages_checksum:
            response['packages'] = packages
            return True, response
        # Nothing to send, and it says the host is still there: the
        # object stays with it (REFERENCE_TAKEOVER_AGE). It asks once
        # an hour when nothing changed. A stand-in with the same lists
        # takes the object over here, there is nothing it would send.
        if os_packages:
            os_packages.touch_report(self.peer.uuid)
            try:
                os_packages._write()
            except Exception as e:
                log_msg = _("Failed to update packages of {os_version}/{arch}: {e}", log=True)[1]
                log_msg = log_msg.format(os_version=os_version, arch=arch, e=e)
                self.logger.critical(log_msg)
        return True, response

    def update_os_packages(self, os_version, arch, set_packages, del_packages):
        """ Take what a reference host reports about the packages its
        system offers. """
        if set_packages is None:
            set_packages = {}
        if del_packages is None:
            del_packages = []
        try:
            check_available_packages(os_version, arch,
                                    set_packages, del_packages)
        except Exception as e:
            log_msg = _("Invalid package list from host '{host}': {e}", log=True)[1]
            log_msg = log_msg.format(host=self.peer.fqdn, e=e)
            self.logger.warning(log_msg)
            return False, "SYNC_INVALID_INVENTORY"
        error = self.check_os_packages_peer(os_version, arch)
        if error:
            return False, error
        os_packages = get_os_packages(os_version, arch)
        exists = True
        if not os_packages:
            exists = False
            os_packages = OsPackages(realm=config.realm,
                                    site=config.site,
                                    os_version=os_version,
                                    arch=arch)
        holder = os_packages.held_by_other(self.peer.uuid)
        if holder:
            return True, {'held_by': holder.name}
        packages_count = len(os_packages.packages) + len(set_packages)
        if packages_count > MAX_AVAILABLE_PACKAGES:
            log_msg = _("Host '{host}' reports too many packages.", log=True)[1]
            log_msg = log_msg.format(host=self.peer.fqdn)
            self.logger.warning(log_msg)
            return False, "SYNC_INVALID_INVENTORY"
        if os_packages.reference_host != self.peer.uuid:
            log_msg = _("Reference host '{host}' writes the packages of {os_version}/{arch}.", log=True)[1]
            log_msg = log_msg.format(host=self.peer.fqdn,
                                    os_version=os_version,
                                    arch=arch)
            self.logger.info(log_msg)
        os_packages.update_packages(set_packages=set_packages,
                                    del_packages=del_packages)
        os_packages.touch_report(self.peer.uuid)
        try:
            if exists:
                os_packages._write()
            else:
                os_packages.add()
        except Exception as e:
            log_msg = _("Failed to update packages of {os_version}/{arch}: {e}", log=True)[1]
            log_msg = log_msg.format(os_version=os_version, arch=arch, e=e)
            self.logger.critical(log_msg)
            return False, "SYNC_FAILED_TO_UPDATE_INVENTORY"
        log_msg = _("Updated packages of {os_version}/{arch} from host '{host}': {set_count} new or changed, {del_count} removed.", log=True)[1]
        log_msg = log_msg.format(os_version=os_version,
                                arch=arch,
                                host=self.peer.fqdn,
                                set_count=len(set_packages),
                                del_count=len(del_packages))
        self.logger.info(log_msg)
        return True, {'held_by': None}

    def sync_offline_token_data(self, data_type,
        object_id, session_uuid, remote_objects):
        """ Handle sync offline token data command. """
        sync_otps = False
        sync_counter = False

        if data_type == "otp":
            log_name = "used OTP"
            sync_otps = True
            object_class = UsedOTP
            expected_type = "used_otp"
        elif data_type == "counter":
            log_name = "token counter"
            sync_counter = True
            object_class = TokenCounter
            expected_type = "token_counter"
        else:
             msg = _("Unknown data type: {data_type}")
             msg = msg.format(data_type=data_type)
             raise OTPmeException(msg)

        token_oid = oid.get(object_id=object_id)
        # Ensure the peer-supplied token OID actually addresses a token,
        # not e.g. a user or policy slot.
        if token_oid.object_type != "token":
            log_msg = _("Rejecting token OID with unexpected type from peer: {peer_fqdn}: {oid}", log=True)[1]
            log_msg = log_msg.format(peer_fqdn=self.peer.fqdn, oid=token_oid)
            self.logger.critical(log_msg)
            status = False
            response = f"SYNC_UNKNOWN_OBJECT: {token_oid}"
            return status, response
        try:
            token = backend.get_object(object_type="token",
                                    object_id=token_oid)
        except Exception as e:
            log_msg = _("Unable to load token: {oid}", log=True)[1]
            log_msg = log_msg.format(oid=token_oid)
            self.logger.critical(log_msg)
            status = False
            response = f"SYNC_UNKNOWN_OBJECT: {token_oid}"
            return status, response

        if token is None:
            log_msg = _("Unknown token: {oid}", log=True)[1]
            log_msg = log_msg.format(oid=token_oid)
            self.logger.critical(log_msg)
            status = False
            response = f"SYNC_UNKNOWN_OBJECT: {token_oid}"
            return status, response

        try:
            session = backend.get_object(uuid=session_uuid,
                                        object_type="session")
        except Exception as e:
            log_msg = _("Unable to load session: {uuid}", log=True)[1]
            log_msg = log_msg.format(uuid=session_uuid)
            self.logger.critical(log_msg)
            status = False
            response = f"SYNC_FAILED_TO_LOAD_SESSION: {session_uuid}"
            return status, response

        if not session:
            log_msg = _("Unknown session: {uuid}", log=True)[1]
            log_msg = log_msg.format(uuid=session_uuid)
            self.logger.critical(log_msg)
            status = status_codes.UNKNOWN_OBJECT
            response = f"SYNC_UNKNOWN_SESSION: {session_uuid}"
            return status, response

        # The session's user must own the token whose offline data is
        # synced, so a host cannot use its own session's offline_data_key
        # to read or inject another user's token data.
        if token.owner_uuid != session.user_uuid:
            log_msg = _("Session user does not own token: {peer_fqdn}: {oid}", log=True)[1]
            log_msg = log_msg.format(peer_fqdn=self.peer.fqdn, oid=token_oid)
            self.logger.warning(log_msg)
            status = status_codes.PERMISSION_DENIED
            response = f"SYNC_PERMISSION_DENIED: {token_oid}"
            return status, response

        offline_data_key = session.offline_data_key
        log_msg = _("Reading {name}s: {oid}", log=True)[1]
        log_msg = log_msg.format(name=log_name, oid=token_oid)
        self.logger.debug(log_msg)
        local_new_objects = []
        local_added_objects = []
        remote_new_objects = {}

        # Get local objects.
        local_objects = self.get_local_token_data(token, data_type)

        for x in remote_objects:
            x_oid = oid.get(object_id=x)
            # Reject OIDs whose object type does not match the requested
            # data type so a peer cannot overwrite arbitrary object slots.
            if x_oid.object_type != expected_type:
                log_msg = _("Rejecting object with unexpected type from peer: {peer_fqdn}: {x_oid} (expected {expected_type})", log=True)[1]
                log_msg = log_msg.format(peer_fqdn=self.peer.fqdn, x_oid=x_oid, expected_type=expected_type)
                self.logger.critical(log_msg)
                continue
            # The injected object must belong to the token being synced so a
            # peer cannot write counter/used_otp records for an unrelated
            # token.
            if x_oid.token_uuid != token.uuid:
                log_msg = _("Rejecting object for unrelated token from peer: {peer_fqdn}: {x_oid}", log=True)[1]
                log_msg = log_msg.format(peer_fqdn=self.peer.fqdn, x_oid=x_oid)
                self.logger.critical(log_msg)
                continue
            x_config = remote_objects[x]
            # Decrypt object config..
            try:
                x_config = ObjectConfig(x_oid, x_config)
                x_config.decrypt(key=offline_data_key, check_encrypted=['OBJECT_HASH', 'COUNTER'])
                x_config.update_checksums(force=True)
            except Exception as e:
                log_msg = _("Failed to decrypt {log_name} from peer: {peer_fqdn}: {x_oid}: {e}", log=True)[1]
                log_msg = log_msg.format(log_name=log_name, peer_fqdn=self.peer.fqdn, x_oid=x_oid, e=e)
                self.logger.critical(log_msg)
                continue
            try:
                x_object = object_class(object_id=x_oid,
                                    object_config=x_config)
                x_object._load()
            except Exception as e:
                log_msg = _("Failed to load token counter: {x_oid}: {e}", log=True)[1]
                log_msg = log_msg.format(x_oid=x_oid, e=e)
                self.logger.critical(log_msg)
                continue
            # The OID is checked above, the content as well: it is what
            # the index is built from below.
            if x_object.token_uuid != x_oid.token_uuid:
                log_msg = _("Rejecting object for unrelated token from peer: {peer_fqdn}: {x_oid}", log=True)[1]
                log_msg = log_msg.format(peer_fqdn=self.peer.fqdn, x_oid=x_oid)
                self.logger.critical(log_msg)
                continue
            # The highest sync time wins in get_token_counter(), also
            # over a resync: one far ahead kept the counter of the token
            # for good.
            if x_object.sync_time is not None \
            and x_object.sync_time > time.time() + MAX_SYNC_TIME_AHEAD:
                log_msg = _("Rejecting object with a sync time in the future from peer: {peer_fqdn}: {x_oid}", log=True)[1]
                log_msg = log_msg.format(peer_fqdn=self.peer.fqdn, x_oid=x_oid)
                self.logger.critical(log_msg)
                continue
            # Make sure we got a valid token counter.
            if sync_counter:
                try:
                    int(x_object.counter)
                except Exception as e:
                    log_msg = _("Got invalid token counter from peer: {fqdn}: {oid}: {error}", log=True)[1]
                    log_msg = log_msg.format(fqdn=self.peer.fqdn, oid=x_oid, error=e)
                    self.logger.critical(log_msg)
                    continue
            # Make sure we got a valid OTP hash.
            if sync_otps:
                try:
                    if x_object.object_hash != x_oid.object_hash:
                        msg = (_("Got wrong OTP hash."))
                        raise OTPmeException(msg)
                except Exception as e:
                    log_msg = _("Got invalid OTP hash from peer: {fqdn}: {oid}", log=True)[1]
                    log_msg = log_msg.format(fqdn=self.peer.fqdn, oid=x_oid)
                    self.logger.critical(log_msg)
                    continue

            if x_oid in local_objects:
                continue

            # Not the INDEX the host sent, see UsedHash.rebuild_index().
            try:
                x_object.rebuild_index()
                x_object.object_config.update_checksums(force=True)
            except Exception as e:
                log_msg = _("Failed to build index of object from peer: {peer_fqdn}: {x_oid}: {e}", log=True)[1]
                log_msg = log_msg.format(peer_fqdn=self.peer.fqdn, x_oid=x_oid, e=e)
                self.logger.critical(log_msg)
                continue

            # Write object to backend.
            try:
                backend.write_config(x_oid, instance=x_object, cluster=True)
                local_added_objects.append(x_oid)
            except Exception as e:
                log_msg = _("Error writing config: {oid}: {error}", log=True)[1]
                log_msg = log_msg.format(oid=x_oid, error=e)
                self.logger.critical(log_msg)

        # Remove outdated objects.
        if sync_otps:
            # Call is_used_otp() with dummy OTP to get expired
            # OTPs removed.
            token.is_used_otp(otp="xxx")
        if sync_counter:
            # Call get_token_counter() to get old counters
            # removed.
            token.get_token_counter()

        # Reload local objects after removing outdated objects.
        local_objects = self.get_local_token_data(token, data_type)

        status = True
        for x_oid in local_objects:
            if x_oid in local_added_objects:
                local_new_objects.append(x_oid)
            if x_oid in remote_objects:
                continue
            # Get object config.
            x_config = backend.read_config(x_oid)
            # Skip missing objects.
            if not x_config:
                continue
            # Encrypted anew from the plain values, with the key of the
            # offline session. encrypt() of the config as read hands back
            # what is on disk, encrypted with the key of this node, which
            # the host cannot decrypt: every offline login of the token
            # then failed until the used OTPs ran out.
            x_config = ObjectConfig(x_oid, x_config.copy(), encrypted=False)
            x_config = x_config.encrypt(key=offline_data_key)
            remote_new_objects[x_oid.full_oid] = x_config.copy()

        object_count = len(remote_new_objects)
        if object_count > 0:
            log_method = self.logger.info
        else:
            log_method = self.logger.debug
        log_msg = _("Sending {count} {name}s: {oid}", log=True)[1]
        log_msg = log_msg.format(count=object_count, name=log_name, oid=token_oid)
        log_method(log_msg)

        object_count = len(local_new_objects)
        if object_count > 0:
            log_method = self.logger.info
        else:
            log_method = self.logger.debug
        log_msg = _("Added {count} {name}s: {oid}", log=True)[1]
        log_msg = log_msg.format(count=object_count, name=log_name, oid=token_oid)
        log_method(log_msg)

        # Build response.
        response = {
                'new_objects'       : remote_new_objects,
                }
        return status, response

    def get_authorized_keys_command(self):
        """ Handle get authorized keys command. """
        result = backend.search(object_type=self.peer.type,
                                attribute="name",
                                value=self.peer.name,
                                return_type="instance")
        if result:
            status = True
            host = result[0]
            auth_keys = host.get_ssh_authorized_keys()
            response = auth_keys
        else:
            status = False
            response, log_msg = _("Unknown {type}: {name}", log=True)
            response = response.format(type=self.peer.type, name=self.peer.name)
            log_msg = log_msg.format(type=self.peer.type, name=self.peer.name)
            self.logger.warning(log_msg)
        return status, response

    def start_sync_command(self):
        """ Handle start sync command. """
        from otpme.lib.classes.command_handler import CommandHandler
        if self.peer.type != "node":
            status = False
            response, log_msg = _("Invalid command for host type: {type}", log=True)
            response = response.format(type=self.peer.type)
            log_msg = log_msg.format(type=self.peer.type)
            self.logger.warning(log_msg)
            return status, response
        # Get command handler.
        command_handler = CommandHandler(interactive=False)

        # Add sync sites command to queue.
        try:
            command_handler.start_sync(sync_type="sites")
        except Exception as e:
            log_msg = _("Error queueing sync sites command: {error}", log=True)[1]
            log_msg = log_msg.format(error=e)
            self.logger.warning(log_msg)

        # Get master site.
        master_site = backend.get_object(object_type="site",
                                uuid=config.realm_master_uuid)
        # Get own site.
        own_site = backend.get_object(object_type="site",
                                    uuid=config.site_uuid)

        # If we are the master node of the master site we have to
        # sync only the site we got notified from.
        if config.master_node and own_site.uuid == master_site.uuid:
            value = self.peer.site
        else:
            # Non-master nodes must sync all sites of their realm.
            value = "*"
        # Get sites to sync.
        sync_sites = backend.search(object_type="site",
                                    attribute="name",
                                    value=value,
                                    realm=config.realm,
                                    return_type="instance")
        response = []
        status = True
        sync_type = "objects"
        for site in sync_sites:
            msg, log_msg = _("Added sync command to queue: {realm}/{name} ({type})", log=True)
            msg = msg.format(realm=site.realm, name=site.name, type=sync_type)
            log_msg = log_msg.format(realm=site.realm, name=site.name, type=sync_type)
            # Check if we are already syncing.
            sync_status = config.get_sync_status(site.realm, site.name, sync_type)
            # Get data to build sync list.
            sync_params = self.peer.get_sync_parameters(site.realm,
                                                    site.name,
                                                    config.uuid)
            # Add current node time. This time is used to prevent
            # the master node from updating the sync status of
            # this node to "running" if the running sync finished
            # while this sync notify request is running.
            sync_params['time'] = time.time()
            # Add sync info.
            sync_params['status'] = sync_status
            sync_params['info'] = msg
            response.append(sync_params)
            # No need to start new sync if one is running.
            if sync_status == "running":
                continue
            # Add sync command to queue.
            try:
                command_handler.start_sync(sync_type=sync_type,
                                            resync=False,
                                            realm=site.realm,
                                            site=site.name)
            except Exception as e:
                log_msg = _("Error queueing sync command: {error}", log=True)[1]
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                status = False
                # Update sync info.
                sync_params['status'] = "failed"
                sync_params['info'] = msg
                break
            # Log add message.
            self.logger.info(log_msg)

        return status, response

    def _process(self, command, command_args, **kwargs):
        """ Handle sync data received from sync_handler. """
        # All valid commands.
        valid_commands = [
                        "start_sync",
                        "get_realms",
                        "get_sites",
                        "get_object",
                        "get_sync_list",
                        "get_last_used",
                        "get_peer_last_used",
                        "get_sync_list_checksum",
                        "add_sync_list_checksum",
                        "get_ssh_authorized_keys",
                        "sync_offline_token_data",
                        "sync_token_data",
                        "get_conf_jobs",
                        "add_conf_result",
                        "get_host_inventory",
                        "update_host_inventory",
                        "get_os_packages",
                        "update_os_packages",
                        "get_cert_renew",
                        "renew_cert",
                        "confirm_cert",
                        ]

        # Indicates if the command was successful.
        status = True
        response = ""

        # Check if we got a valid command.
        if not command in valid_commands:
            message = _("Unknown command: {cmd}")
            message = message.format(cmd=command)
            status = False
            return self.build_response(status, message)

        if not self.authenticated or not self.peer:
            message = _("Please auth first.")
            status = status_codes.NEED_HOST_AUTH
            return self.build_response(status, message)

        # Set proctitle to contain the command. Not with connections in
        # threads: the title is the one of the whole process.
        if config.proc_mode == "multiprocessing":
            new_proctitle = f"{self.proctitle} ({command})"
            setproctitle.setproctitle(new_proctitle)

        # What the code of the peer reads, said with get_sites and
        # get_object. A peer that says nothing runs code from before the
        # versions were counted, and reads version 1 of everything.
        self.peer_config_versions = command_args.get('config_versions') or {}

        # Check for quorum.
        if config.host_data['type'] == "node":
            if self.peer.type == "host":
                if not config.use_api:
                    if not config.cluster_quorum:
                        #status = status_codes.NO_CLUSTER_QUORUM
                        status = False
                        response = _("No cluster quorum.")
                        return self.build_response(status, response)

        if command != "get_object":
            if config.debug_level("protocol") > 0:
                log_msg = _("Processing sync command: {cmd}", log=True)[1]
                log_msg = log_msg.format(cmd=command)
                self.logger.debug(log_msg)

        # Check if sync with peer realm is disabled.
        peer_realm = backend.get_object(object_type="realm",
                                    uuid=self.peer.realm_uuid)
        if not peer_realm.sync_enabled:
            message = _("Synchronization disabled with realm: {name}")
            message = message.format(name=peer_realm.name)
            status = status_codes.SYNC_DISABLED
            return self.build_response(status, message)

        # Check if sync with peer site is disabled.
        peer_site = backend.get_object(object_type="site",
                                    uuid=self.peer.site_uuid)
        if not peer_site.sync_enabled:
            message = _("Synchronization disabled with site: {name}")
            message = message.format(name=peer_site.name)
            status = status_codes.SYNC_DISABLED
            return self.build_response(status, message)

        # No objects while our site is in maintenance: they are being
        # brought up to new versions by "otpme-site upgrade", and a peer
        # would fetch what is not done yet and then all of it again.
        # Token data, last used times, inventories and conf jobs go on;
        # they are no object sync, and the logins need the token data.
        #
        # Not for a node of our own site. It is of the cluster: the
        # writes of the upgrade reach it through the cluster journal,
        # which only a member gets, and it becomes one by this sync
        # (clusterd, do_master_node_sync()). Refused, it would miss them
        # and stay out of the cluster -- and a site with few nodes out of
        # its quorum.
        own_node = (self.peer.type == "node"
                    and self.peer.site_uuid == config.site_uuid)
        if command in MAINTENANCE_REFUSED_COMMANDS and not own_node:
            if maintenance.is_active():
                message = _("Site is in maintenance, no objects are handed out: {site}")
                message = message.format(site=config.site)
                status = status_codes.SITE_MAINTENANCE
                return self.build_response(status, message)

        # The inventory commands, before the sync parameters below.
        #
        # Those describe an object sync: which object types this peer
        # gets, which objects to leave out, whether it gets the admin
        # objects. An inventory is none of that -- it travels the other
        # way, it is one object of the peer's own, and who may send it
        # is peer_may_report_inventory() and nothing else.
        #
        # Going through them refused every node of another site with
        # "Permission denied: <admin user>": a node that does not get
        # the admin objects is refused outright there, which is right
        # for an object sync and has nothing to do with an inventory.
        if command == "get_host_inventory":
            # confd asks what we know about its host, see
            # daemon/confd.py and confd/inventory.py.
            packages_checksum = command_args.get('packages_checksum')
            hardware_checksum = command_args.get('hardware_checksum')
            status, response = self.get_host_inventory(packages_checksum,
                                            hardware_checksum=hardware_checksum)
            return self.build_response(status, response)

        if command == "update_host_inventory":
            status, response = self.update_host_inventory(
                                    os_name=command_args.get('os'),
                                    os_version=command_args.get('os_version'),
                                    kernel=command_args.get('kernel'),
                                    reboot_required=command_args.get('reboot_required'),
                                    otpme_version=command_args.get('otpme_version'),
                                    arch=command_args.get('arch'),
                                    set_packages=command_args.get('set_packages'),
                                    del_packages=command_args.get('del_packages'),
                                    hardware=command_args.get('hardware'),
                                    cert_valid_from=command_args.get('cert_valid_from'),
                                    cert_valid_until=command_args.get('cert_valid_until'))
            return self.build_response(status, response)

        # What a reference host reports, the same way and for the same
        # reasons as the inventory (see os_packages.py).
        if command == "get_os_packages":
            status, response = self.get_os_packages(
                                    os_version=command_args.get('os_version'),
                                    arch=command_args.get('arch'),
                                    packages_checksum=command_args.get('packages_checksum'))
            return self.build_response(status, response)

        if command == "update_os_packages":
            status, response = self.update_os_packages(
                                    os_version=command_args.get('os_version'),
                                    arch=command_args.get('arch'),
                                    set_packages=command_args.get('set_packages'),
                                    del_packages=command_args.get('del_packages'))
            return self.build_response(status, response)

        # The certificate of the host, see host_cert_renew.py. No object
        # sync either.
        if command in ("get_cert_renew", "renew_cert", "confirm_cert"):
            status, response = self.handle_cert_renew(command, command_args)
            return self.build_response(status, response)

        # Before the sync parameters as well: the peer asks about objects
        # of its own site, which are no part of what it syncs from us.
        if command == "get_peer_last_used":
            status, response = self.get_peer_last_used_times()
            return self.build_response(status, response)

        # Get sync realm/site.
        try:
            sync_realm = command_args['realm']
        except Exception:
            sync_realm = config.realm
        try:
            sync_site = command_args['site']
        except Exception:
            sync_site = config.site
        try:
            peer_skip_admin = command_args['skip_admin']
        except Exception:
            peer_skip_admin = False
        try:
            peer_skip_users = command_args['skip_users']
        except Exception:
            peer_skip_users = []
        try:
            peer_skip_list = command_args['skip_list']
        except Exception:
            peer_skip_list = []

        if command == "start_sync":
            status, response = self.start_sync_command()
            return self.build_response(status, response)

        # Only realm/site master node is allowed to sync all sites to peer.
        refusal = get_master_sync_refusal(self.peer.type, sync_realm, sync_site)
        if refusal:
            status, response, log_msg = refusal
            if status == status_codes.NO_MASTER_NODE:
                self.logger.info(log_msg)
            else:
                self.logger.warning(log_msg)
            return self.build_response(status, response)

        # Get sync parameters of peer syncing with us.
        try:
            sync_params = self.peer_sync_params[self.peer.uuid][sync_realm][sync_site]
        except KeyError:
            # Cache sync parameters for peer to speedup processing.
            try:
                sync_params = self.peer.get_sync_parameters(sync_realm,
                                                            sync_site,
                                                            self.peer.uuid)
            except UnknownObject as e:
                status = status_codes.UNKNOWN_OBJECT
                response, \
                log_msg = _("Failed to get sync parameters for host: {host}: {site}", log=True)
                site_id = f"{sync_realm}/{sync_site}"
                response = response.format(host=self.peer.name, site=site_id)
                log_msg = log_msg.format(host=self.peer.name, site=site_id)
                self.logger.warning(log_msg)
                return self.build_response(status, response)
            if self.peer.uuid not in self.peer_sync_params:
                self.peer_sync_params[self.peer.uuid] = {}
            if sync_realm not in self.peer_sync_params[self.peer.uuid]:
                self.peer_sync_params[self.peer.uuid][sync_realm] = {}
            self.peer_sync_params[self.peer.uuid][sync_realm][sync_site] = sync_params

        skip_admin = sync_params['skip_admin']
        skip_users = sync_params['skip_users']
        skip_list = sync_params['skip_list']
        include_templates = sync_params['include_templates']
        sync_object_types = list(sync_params['object_types'])
        valid_object_types = list(sync_params['valid_object_types'])
        try:
            include_uuids = dict(sync_params['include_uuids'])
        except Exception:
            include_uuids = None
        # Check admin user access.
        if peer_skip_admin:
            skip_admin = True
        else:
            if self.peer.type == "node" and skip_admin:
                admin_token = backend.get_object(uuid=config.admin_token_uuid)
                admin_user = backend.get_object(uuid=admin_token.owner_uuid)
                message = _("Permission denied: {oid}")
                message = message.format(oid=admin_user.oid)
                status = status_codes.PERMISSION_DENIED
                return self.build_response(status, message)
            skip_admin = False
        # Merge sync parameters.
        for x in peer_skip_users:
            if x in skip_users:
                continue
            skip_users.append(x)
        for x in peer_skip_list:
            if x in skip_list:
                continue
            skip_list.append(x)
        # A host gets its own host object and none of the others: it
        # reads them only to check the key of a host it opens a remote
        # access session (otpme-shell) to, and that it does against the
        # keys it pins (PIN_HOST_KEYS), which it says with the command.
        # The keys are public, so a host that says so gets no more than
        # it got before.
        if self.peer.type == "host" and "host" in sync_object_types:
            if not command_args.get('pin_host_keys'):
                sync_object_types.remove("host")
                if include_uuids is None:
                    include_uuids = {}
                include_uuids['host'] = [self.peer.uuid]

        if command == "get_sites":
            try:
                response = self.get_sites_command()
                status = True
            except Exception as e:
                response, log_msg = _("Failed to get sites: {error}", log=True)
                response = response.format(error=e)
                log_msg = log_msg.format(error=e)
                self.logger.warning(log_msg)
                status = False
            return self.build_response(status, response)

        if command == "get_sync_list":
            response = self.get_sync_list_command(sync_realm,
                                                sync_site,
                                                sync_object_types,
                                                skip_list,
                                                skip_users,
                                                skip_admin,
                                                include_templates,
                                                include_uuids,
                                                sync_params)
            return self.build_response(status, response)

        if command == "add_sync_list_checksum":
            try:
                peer_checksum = command_args['checksum']
            except Exception:
                status = False
                response = _("Missing peer checksum: add_sync_list_checksum: {peer}")
                response = response.format(peer=self.peer)
                return self.build_response(status, response)

            try:
                object_types = command_args['object_types']
            except Exception:
                object_types = None

            response = self.add_sync_list_checksum_command(sync_realm,
                                                            sync_site,
                                                            object_types,
                                                            peer_checksum)
            return self.build_response(status, response)

        if command == "get_object":
            try:
                object_id = command_args['object_id']
            except Exception:
                response = _("SYNC_INCOMPLETE_COMMAND: Missing object ID.")
                status = False
                return self.build_response(status, response)

            object_id = oid.get(object_id=object_id)
            try:
                remote_checksums = command_args['object_checksums']
            except Exception:
                remote_checksums = None

            status, response = self.get_object_command(object_id,
                                                    valid_object_types,
                                                    remote_checksums)
            return self.build_response(status, response)

        if command == "get_last_used":
            if self.peer.type != "node":
                response = _("Permission denied.")
                log_msg = _("Permission denied for last used times: {peer_type} {realm}/{site}/{name}: {reason}", log=True)[1]
                log_msg = log_msg.format(peer_type=self.peer.type,
                                        realm=self.peer.realm,
                                        site=self.peer.site,
                                        name=self.peer.name,
                                        reason=_("not a node", log=True)[1])
                status = False
                self.logger.warning(log_msg)
                return self.build_response(status, response)
            # Of the site asked about: a node of our site asks its master
            # about the other sites as well, and gets them from it.
            status, response = self.get_last_used_times(sync_object_types,
                                                        realm=sync_realm,
                                                        site=sync_site)
            return self.build_response(status, response)

        if command == "get_conf_jobs":
            # confd asks for the jobs of its host, see daemon/confd.py.
            known_jobs = command_args.get('known_jobs')
            status, response = self.get_conf_jobs(known_jobs)
            return self.build_response(status, response)

        if command == "add_conf_result":
            try:
                result = command_args['result']
            except Exception:
                response, log_msg = _("SYNC_INCOMPLETE_COMMAND: Missing job result.", log=True)
                status = False
                self.logger.warning(log_msg)
                return self.build_response(status, response)
            status, response = self.add_conf_result(result)
            return self.build_response(status, response)

        if command == "sync_offline_token_data":
            try:
                data_type = command_args['data_type']
            except Exception:
                data_type = None
                response, log_msg = _("SYNC_INCOMPLETE_COMMAND: Missing data type.", log=True)
                status = False
                self.logger.warning(log_msg)
                return self.build_response(status, response)

            try:
                object_id = command_args['token_oid']
            except Exception:
                response, log_msg = _("SYNC_INCOMPLETE_COMMAND: Missing object ID.", log=True)
                status = False
                self.logger.warning(log_msg)
                return self.build_response(status, response)

            try:
                session_uuid = command_args['session_uuid']
            except Exception:
                session_uuid = None
                response, log_msg = _("SYNC_INCOMPLETE_COMMAND: Missing session UUID.", log=True)
                status = False
                self.logger.warning(log_msg)
                return self.build_response(status, response)

            try:
                remote_objects = command_args['remote_objects']
            except Exception:
                remote_objects = None
                response, log_msg = _("SYNC_INCOMPLETE_COMMAND: Missing list with known OTPs.", log=True)
                status = False
                self.logger.warning(log_msg)
                return self.build_response(status, response)

            status, response = self.sync_offline_token_data(data_type,
                                                            object_id,
                                                            session_uuid,
                                                            remote_objects)
            return self.build_response(status, response)

        if command == "sync_token_data":
            # Node-only: full node-to-node token-data replication. Hosts
            # sync token data exclusively via sync_offline_token_data
            # (command_handler enforces offline=True for hosts).
            if self.peer.type != "node":
                response, log_msg = _("Permission denied.", log=True)
                self.logger.warning(log_msg)
                return self.build_response(False, response)
            try:
                data_type = command_args['data_type']
            except Exception:
                data_type = None
                response, log_msg = _("SYNC_INCOMPLETE_COMMAND: Missing data type.", log=True)
                status = False
                self.logger.warning(log_msg)
                return self.build_response(status, response)

            try:
                remote_objects = command_args['remote_objects']
            except Exception:
                remote_objects = None
                response, log_msg = _("SYNC_INCOMPLETE_COMMAND: Missing list with known OTPs.", log=True)
                status = False
                self.logger.warning(log_msg)
                return self.build_response(status, response)

            status, response = self.sync_token_data(data_type, remote_objects)
            return self.build_response(status, response)

        if command == "get_ssh_authorized_keys":
            try:
                status, response = self.get_authorized_keys_command()
            except Exception as e:
                status = False
                response = _("Failed to get SSH authorized keys: {error}")
                response = response.format(error=e)
            return self.build_response(status, response)

    def _close(self):
        pass

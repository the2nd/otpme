# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {}")
        msg = msg.format(__name__)
        print(msg)
except Exception:
    pass

import time

from otpme.lib import config
from otpme.lib.extensions.ldif_handler import OTPmeLDIFHandler

from otpme.lib.exceptions import *

EXTENSION_NAME = "base"
default_callback = config.get_callback()

# LDAP wants these as GeneralizedTime in UTC, e.g. 20261124173701Z
# (RFC 4512 3.3.13 and 3.3.14). It sorts like the time it is, so an
# index search with >= or <= works on the text.
TIMESTAMP_ATTRIBUTES = ['createTimestamp', 'modifyTimestamp']
GENERALIZED_TIME_FORMAT = "%Y%m%d%H%M%SZ"

def generalized_time(timestamp):
    """ A unix time as LDAP GeneralizedTime in UTC. """
    return time.strftime(GENERALIZED_TIME_FORMAT, time.gmtime(int(timestamp)))

REGISTER_BEFORE = []
REGISTER_AFTER = ["otpme.lib.extensions.ldif_handler"]

def register():
    #register_backend()
    config.register_extension(EXTENSION_NAME)
    config.register_default_extension("realm", EXTENSION_NAME)
    config.register_default_extension("site", EXTENSION_NAME)
    config.register_default_extension("unit", EXTENSION_NAME)
    config.register_default_extension("user", EXTENSION_NAME)
    config.register_default_extension("group", EXTENSION_NAME)
    config.register_default_extension("role", EXTENSION_NAME)

#def register_backend():
#    # Register index attributes.
#    config.register_index_attribute('cn', ldif=True)
#    config.register_index_attribute('sn', ldif=True)
#    config.register_index_attribute('uid', ldif=True)
#    config.register_index_attribute('mail', ldif=True)
#    config.register_index_attribute('entryUUID', ldif=True)
#    config.register_index_attribute('givenName', ldif=True)
#    config.register_index_attribute('employeeNumber', ldif=True)
#    config.register_index_attribute('createTimestamp', ldif=True)
#    config.register_index_attribute('modifyTimestamp', ldif=True)

class OTPmeExtension(OTPmeLDIFHandler):
    def __init__(self):
        self.name = EXTENSION_NAME
        self.need_extensions = []
        self.update_childs = {}

        self.valid_hooks = {
                            'all' : {
                                        'rename'                    : 'rename',
                                        'update_modified_timestamp' : 'update_modified_timestamp',
                                        'site_move'                 : 'site_move',
                                    },
                            'realm' : {
                                        'change_description'    : 'change_description',
                                    },
                            'site'  : {
                                        'change_description'    : 'change_description',
                                    },
                            'unit'  : {
                                        #'update_dn'             : 'update_dn',
                                        'change_unit'           : 'change_unit',
                                        'change_description'    : 'change_description',
                                    },
                            'user' : {
                                        #'update_dn'             : 'update_dn',
                                        'change_unit'           : 'change_unit',
                                        'change_description'    : 'change_description',
                                    },
                            'group' : {
                                        'change_unit'           : 'change_unit',
                                        'change_description'    : 'change_description',
                                    },
                            'role' : {
                                        'change_unit'           : 'change_unit',
                                        'change_description'    : 'change_description',
                                    },
                            }

        #module_path = os.path.dirname(__file__)
        self.schema_files = [
                            "core.schema",
                            "cosine.schema",
                            "inetorgperson.schema",
                            "misc.schema",
                            "otpme.schema",
                            ]

        for f in list(self.schema_files):
            self.schema_files.append(os.path.join(config.schema_dir, f))
            #self.schema_files.append(f"{module_path}/{f}")
            self.schema_files.remove(f)

        self.object_types = [ 'realm', 'site', 'unit', 'user', 'group', 'role', 'host', 'node' ]

        self.object_classes = {
                            'realm' : [ 'dcObject', 'organization' ],
                            'site' : [ 'organizationalUnit' ],
                            'unit' : [ 'organizationalUnit' ],
                            'host' : [ 'account' ],
                            'node' : [ 'account' ],
                            # No "nisMailAlias": that class is STRUCTURAL, so
                            # it cannot be put on a user entry that already is
                            # an inetOrgPerson. Mail aliases are otpmeMailAlias
                            # (otpmeUser), see deploy/schema/otpme.schema.
                            'user' : [ 'organizationalPerson', 'person', 'inetOrgPerson', 'inetLocalMailRecipient', 'otpmeUser' ],
                            'role' : [ 'organizationalRole' ],
                            'group' : [],
                        }


        self.default_classes = {
                            'realm' : [ 'dcObject', 'organization' ],
                            'site' : [ 'organizationalUnit' ],
                            'unit' : [ 'organizationalUnit' ],
                            'user' : [ 'organizationalPerson', 'person', 'inetOrgPerson', 'otpmeUser' ],
                            'role' : [ 'organizationalRole' ],
                            'group' : [],
                        }

        # Attributes that are not deps of any object class.
        self.object_attributes = {
                                    'all' : [ 'entryUUID', 'createTimestamp', 'modifyTimestamp' ],
                                }

        self.default_attributes = {
                            # FIXME: description needs objectClass organization which needs attribute o
                            #'realm' : [ 'dc', 'description' ],
                            'realm' : [ 'dc' ],
                            'site' : [ 'ou', 'description' ],
                            'unit' : [ 'ou', 'description' ],
                            'user' : [ 'uid', 'sn', 'cn', 'l', 'description' ],
                            'role' : [ 'cn', 'description' ],
                            'group' : [],
                            'all' : [ 'entryUUID', 'createTimestamp', 'modifyTimestamp' ],
                        }

        self.attribute_mappings = {
                                'all' : {
                                            'entryUUID' : [ 'uuid' ],
                                            'description' : [ 'description' ],
                                            'createTimestamp' : [ 'create_time' ],
                                            'modifyTimestamp' : [ 'last_modified' ],
                                        },
                                'user' : {
                                            'uid' : [ 'name' ],
                                            'cn' : [ ('givenName', 'sn'), 'name' ],
                                            'displayName' : [ ('givenName', 'sn'), 'name' ],
                                        },
                                'role' : {
                                            'cn' : [ 'name' ],
                                        },
                            }

        self.allow_reverse_mappings = {
                                'all' : {
                                            'description' : [ 'description' ],
                                        },
                            }

        self.read_only_attributes = {
                            'realm' : [ 'dc' ],
                            'site'  : [ 'ou' ],
                            'unit'  : [ 'ou' ],
                            'user'  : [ 'uid' ],
                            'group' : [],
                            'role'  : [],
                        }

        self.rename_no_update = []

        self.acls = []
        self.value_acls = {}

        # Call parent class init.
        OTPmeLDIFHandler.__init__(self)

    def _preload(self):
        return

    def get_attribute_mapping(self, o, attribute):
        """ Get value of mapped attribute(s). The timestamps are unix
        times on the object, LDAP gets them as GeneralizedTime. """
        values = super().get_attribute_mapping(o, attribute)
        if attribute not in TIMESTAMP_ATTRIBUTES:
            return values
        return [generalized_time(x) for x in values]

    def upgrade_timestamps(self, o, callback=default_callback):
        """ Write the timestamps of an object from before they were
        GeneralizedTime again, from create_time and last_modified as
        they are. Returns True if one was old. The caller writes the
        object without a new last_modified: nobody changed it. """
        def is_old(attribute):
            # The stored value, not the mapping: that is new already.
            values = o.get_extension_attribute(extension=self.name,
                                                attribute=attribute)
            return bool(values) and str(values[0]).isdigit()
        upgraded = False
        if is_old("createTimestamp"):
            self.del_attribute(o=o,
                        a="createTimestamp",
                        ignore_missing=True,
                        callback=callback)
            self.add_attribute(o=o,
                        a="createTimestamp",
                        ignore_ro=True,
                        callback=callback)
            upgraded = True
        if is_old("modifyTimestamp"):
            self.update_modified_timestamp(o, callback=callback)
            upgraded = True
        return upgraded

    def verify_attribute_value(self, o, a, v, callback=default_callback):
        """ Check if the attribute value is valid for this object. """
        return

    def gen_attribute_value(self, o, a, callback=default_callback):
        """ Generate new attribute value depending on object type """
        if o.type == "realm":
            if a == "dc":
                return o.name.split(".")[0]

        if o.type == "site":
            if a == "ou":
                return o.name
            if a == "l":
                return o.name
            if a == "description":
                if o.description:
                    return o.description

        if o.type == "unit":
            if a == "ou":
                return o.name
            if a == "description":
                if o.description:
                    return o.description

        if o.type == "user":
            if a == "sn":
                return o.name
            if a == "l":
                return o.site

    def rename(self, o, old_name, new_name, callback=default_callback, **kwargs):
        """ Handle rename hook. """
        # Get current DN attribute.
        try:
            dn_attribute = config.dn_attributes[o.type]
        except Exception:
            return callback.ok()

        modified_attributes = super().rename(o, old_name,
                                                                new_name,
                                                                callback=callback,
                                                                **kwargs)
        if dn_attribute not in modified_attributes:
            return callback.ok()

        # Get current DN.
        current_dn = o.get_attribute("dn")
        if not current_dn:
            msg = _("Unable to rename object: Cannot get DN: {} > {}")
            msg = msg.format(old_name, new_name)
            return callback.error(msg)
        current_dn = current_dn[0]

        # Remove current DN.
        o.del_ldif([("dn", current_dn)])

        # Build new DN.
        dn = self.build_dn(o, dn_attribute)
        if not dn:
            msg = _("Unable to rename object: Cannot build DN: {} > {}")
            msg = msg.format(old_name, new_name)
            return callback.error(msg)
        # Add new DN.
        o.add_ldif([["dn", dn]], position=0)

        return callback.ok()

    def change_description(self, o, callback=default_callback, **kwargs):
        """ Handle change_description hook. """
        if o.description:
            try:
                self.add_attribute_value(o=o,
                                    attribute='description',
                                    value=o.description,
                                    verify=True,
                                    auto_value=True,
                                    callback=callback)
            except AlreadyExists:
                pass
        else:
            self.del_attribute(o=o, a="description", callback=callback)
        return callback.ok()

    def site_move(self, o, callback=default_callback, **kwargs):
        """ Handle site_move hook. """
        try:
            dn_attribute = config.dn_attributes[o.type]
        except Exception:
            return callback.ok()
        # Remove old DN attribute.
        current_dn = o.get_attribute("dn")[0]
        o.del_ldif([("dn", current_dn)])
        # Add new DN attribute
        dn = self.build_dn(o, dn_attribute)
        o.add_ldif([["dn", dn]], position=0)
        # Update location.
        if o.type == "user":
            self.del_attribute(o=o, a="l", callback=callback)
            self.add_attribute_value(o=o,
                                attribute="l",
                                value=o.site,
                                verify=True,
                                auto_value=True,
                                callback=callback)
        return callback.ok()

    def update_modified_timestamp(self, o, callback=default_callback, **kwargs):
        """ Handle update_modified_timestamp hook. """
        # Remove old timestamp attribute.
        self.del_attribute(o=o,
                    a="modifyTimestamp",
                    ignore_missing=True,
                    callback=callback)
        if o.last_modified:
            self.add_attribute_value(o=o,
                                attribute="modifyTimestamp",
                                value=generalized_time(o.last_modified),
                                verify=True,
                                auto_value=True,
                                callback=callback)
        return callback.ok()

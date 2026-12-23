# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import config
from otpme.lib import backend
from otpme.lib.cli import register_cli
from otpme.lib.cli import get_policies_string
from otpme.lib.classes.site import get_acls
from otpme.lib.classes.site import get_value_acls

from otpme.lib.exceptions import *

table_headers = [
                "site",
                "status",
                "version",
                "auth",
                "sync",
                "trusts",
                "address",
                "auth_fqdn",
                "mgmt_fqdn",
                "sso_fqdn",
                "rest_fqdn",
                "policies",
                "description",
                ]

# Shown with "--fields +rest_fqdn".
optional_fields = [
                "rest_fqdn",
                ]

REGISTER_BEFORE = []
REGISTER_AFTER = ["otpme.lib.filetools"]

def register():
    return_attributes = [
                        'name',
                        'sub',
                        'auth_fqdn',
                        'mgmt_fqdn',
                        'sso_fqdn',
                        'rest_fqdn',
                        'address',
                        'enabled',
                        'description',
                        'trusted_site',
                        'auth_enabled',
                        'sync_enabled',
                        'otpme_version',
                        ]
    read_acls, write_acls = get_acls(split=True)
    read_value_acls, write_value_acls = get_value_acls(split=True)
    for acl in read_value_acls:
        for x in read_value_acls[acl]:
            x_acl = f"{acl}:{x}"
            read_acls.append(x_acl)
    for acl in write_value_acls:
        for x in write_value_acls[acl]:
            x_acl = f"{acl}:{x}"
            write_acls.append(x_acl)
    # Remove duplicates.
    read_acls = set(read_acls)
    write_acls = set(write_acls)
    register_cli(name="site",
                table_headers=table_headers,
                return_attributes=return_attributes,
                row_getter=row_getter,
                write_acls=write_acls,
                read_acls=read_acls,
                optional_fields=optional_fields,
                max_len=30)

def row_getter(realm, site, site_order, site_data, acls,
    limit=None, output_fields=None, acl_checker=None, max_policies=5,
    **kwargs):
    """ Build table rows for sites. """
    if output_fields is None:
        output_fields = []
    _result = []
    if limit is None:
        if len(site_order) == 1:
            limit = 30
    if limit is not None:
        max_policies = limit
    for site_uuid in site_order:
        row = []
        site_name = site_data[site_uuid]['name']
        site_address = site_data[site_uuid]['address'][0]
        try:
            sub = site_data[site_uuid]['sub'][0]
        except KeyError:
            sub = False
        try:
            site_auth_fqdn = site_data[site_uuid]['auth_fqdn'][0]
        except KeyError:
            site_auth_fqdn = "Unknown"
        try:
            site_mgmt_fqdn = site_data[site_uuid]['mgmt_fqdn'][0]
        except KeyError:
            site_mgmt_fqdn = "Unknown"
        try:
            site_sso_fqdn = site_data[site_uuid]['sso_fqdn'][0]
        except KeyError:
            site_sso_fqdn = "Unknown"
        # A site from before upgrade 21 has none yet.
        try:
            site_rest_fqdn = site_data[site_uuid]['rest_fqdn'][0]
        except KeyError:
            site_rest_fqdn = ""
        try:
            enabled = site_data[site_uuid]['enabled'][0]
        except Exception:
            enabled = False
        try:
            trusted_sites = site_data[site_uuid]['trusted_site']
        except Exception:
            trusted_sites = []
        try:
            sync_enabled = site_data[site_uuid]['sync_enabled'][0]
        except Exception:
            sync_enabled = False
        try:
            auth_enabled = site_data[site_uuid]['auth_enabled'][0]
        except Exception:
            auth_enabled = False
        try:
            description = site_data[site_uuid]['description'][0]
        except Exception:
            description = None
        # None for a site that was not brought up to a version by
        # "otpme-site upgrade" yet.
        try:
            otpme_version = site_data[site_uuid]['otpme_version'][0]
        except Exception:
            otpme_version = None

        # Get object ACLs.
        try:
            site_acls = acls[site_uuid]
        except Exception:
            site_acls = {}

        # Get ACL checker.
        check_acl = acl_checker(site_acls)

        # Realmname.
        if "site" in output_fields:
            row.append(site_name)
        # Status.
        if "status" in output_fields:
            if site_uuid == config.realm_master_uuid:
                site_type = "Master"
            else:
                if sub:
                    site_type = "Sub"
                else:
                    site_type = "Slave"
            if not enabled:
                site_type = f"{site_type} (D)"
            row.append(site_type)
        # The OTPme version the site was brought up to. Shown to whoever
        # sees the site, as its status is.
        if "version" in output_fields:
            row.append(otpme_version or "")
        # Auth enabled.
        if "auth" in output_fields:
            if check_acl("view:auth") \
            or check_acl("enable:auth") \
            or check_acl("disable:auth"):
                if auth_enabled:
                    row.append("Enabled")
                else:
                    row.append("Disabled")
            else:
                row.append("-")
        # Sync enabled.
        if "sync" in output_fields:
            if check_acl("view:sync") \
            or check_acl("enable:sync") \
            or check_acl("disable:sync"):
                if sync_enabled:
                    row.append("Enabled")
                else:
                    row.append("Disabled")
            else:
                row.append("-")
        # Trusts.
        if "trusts" in output_fields:
            if check_acl("view:trusts") \
            or check_acl("add:trust") \
            or check_acl("delete:trust"):
                _trusted_sites = []
                for x in trusted_sites:
                    x_oid = backend.get_oid(x, instance=True)
                    _trusted_sites.append(x_oid.name)
                row.append(",".join(_trusted_sites))
            else:
                row.append("-")
        # Addresses.
        if "address" in output_fields:
            if check_acl("view:address") \
            or check_acl("edit:address"):
                row.append(site_address)
            else:
                row.append("-")
        if "auth_fqdn" in output_fields:
            if check_acl("view:auth_fqdn") \
            or check_acl("edit:auth_fqdn"):
                row.append(site_auth_fqdn)
            else:
                row.append("-")
        if "mgmt_fqdn" in output_fields:
            if check_acl("view:mgmt_fqdn") \
            or check_acl("edit:mgmt_fqdn"):
                row.append(site_mgmt_fqdn)
            else:
                row.append("-")
        if "sso_fqdn" in output_fields:
            if check_acl("view:sso_fqdn") \
            or check_acl("edit:sso_fqdn"):
                row.append(site_sso_fqdn)
            else:
                row.append("-")
        if "rest_fqdn" in output_fields:
            if check_acl("view:rest_fqdn") \
            or check_acl("edit:rest_fqdn"):
                row.append(site_rest_fqdn)
            else:
                row.append("-")
        # Policies.
        if "policies" in output_fields:
            if check_acl("view:policies") \
            or check_acl("assign:policy") \
            or check_acl("remove:policy"):
                policies_string = get_policies_string(object_type="site",
                                                    object_uuid=site_uuid,
                                                    max_policies=max_policies)
                row.append(policies_string)
            else:
                row.append("-")
        # Description.
        if "description" in output_fields:
            if check_acl("view:description") \
            or check_acl("edit:description"):
                if description is None:
                    description_string = ""
                else:
                    description_string = description
                row.append(description_string)
            else:
                row.append("-")
        # Build row entry.
        entry = {
                'uuid'              : site_uuid,
                'name'              : site_name,
                'row'               : row,
                }
        _result.append(entry)
    return _result

# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module_name}")
        msg = msg.format(module_name=__name__)
        print(msg)
except Exception:
    pass

from otpme.lib import backend
from otpme.lib.cli import register_cli
from otpme.lib.cli import get_unit_string
from otpme.lib.cli import get_policies_string
from otpme.lib.classes.swbundle import get_acls
from otpme.lib.classes.swbundle import get_value_acls

from otpme.lib.exceptions import *

table_headers = [
                "swbundlename",
                "unit",
                "status",
                "packages",
                "bundles",
                "users",
                "hosts",
                "policies",
                "inherit",
                "description",
                ]

REGISTER_BEFORE = []
REGISTER_AFTER = ["otpme.lib.filetools"]

def register():
    return_attributes = [
                        'name',
                        'enabled',
                        'unit',
                        'package',
                        'description',
                        'acl_inheritance_enabled',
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
    register_cli(name="swbundle",
                table_headers=table_headers,
                return_attributes=return_attributes,
                row_getter=row_getter,
                write_acls=write_acls,
                read_acls=read_acls,
                max_len=30)

def row_getter(realm, site, swbundle_order, swbundle_data, acls,
    limit=None, max_policies=5, max_members=5, output_fields=None,
    acl_checker=None, **kwargs):
    """ Build table rows for software bundles. """
    if output_fields is None:
        output_fields = []
    _result = []
    if limit is None:
        if len(swbundle_order) == 1:
            limit = 30
    if limit is not None:
        max_policies = limit
        max_members = limit
    for swbundle_uuid in swbundle_order:
        row = []
        x_data = swbundle_data[swbundle_uuid]
        swbundle_name = x_data['name']
        unit_uuid = x_data['unit'][0]
        try:
            enabled = x_data['enabled'][0]
        except Exception:
            enabled = False
        packages = sorted(x_data.get('package') or [])
        try:
            description = x_data['description'][0]
        except Exception:
            description = None
        try:
            acl_inheritance_enabled = x_data['acl_inheritance_enabled'][0]
        except Exception:
            acl_inheritance_enabled = False

        # Get object ACLs.
        try:
            swbundle_acls = acls[swbundle_uuid]
        except Exception:
            swbundle_acls = {}

        # Get ACL checker.
        check_acl = acl_checker(swbundle_acls)

        if "swbundlename" in output_fields:
            row.append(swbundle_name)
        if "unit" in output_fields:
            unit_string = get_unit_string(unit_uuid)
            row.append(unit_string)
        if "status" in output_fields:
            if check_acl("view:status") \
            or check_acl("enable:object") \
            or check_acl("disable:object"):
                if enabled:
                    enabled_string = _("Enabled")
                else:
                    enabled_string = _("Disabled")
                row.append(enabled_string)
            else:
                row.append("-")
        if "packages" in output_fields:
            if check_acl("view:packages") \
            or check_acl("add:package") \
            or check_acl("remove:package"):
                x_packages = packages[:max_members]
                if len(packages) > max_members:
                    msg = _("({processed} of {total} total)")
                    msg = msg.format(processed=len(x_packages), total=len(packages))
                    x_packages.append(msg)
                row.append("\n".join(x_packages))
            else:
                row.append("-")
        # Members, through the index as the VLAN table does it.
        member_types = (
                        ('bundles', 'bundle', 'swbundle', 'inherit'),
                        ('users', 'user', 'user', 'user'),
                        ('hosts', 'host', 'host', 'host'),
                        )
        for x_field, x_acl, x_type, x_attr in member_types:
            if x_field not in output_fields:
                continue
            if not check_acl(f"view:{x_field}") \
            and not check_acl(f"add:{x_acl}") \
            and not check_acl(f"remove:{x_acl}"):
                row.append("-")
                continue
            x_count, \
            x_result = backend.search(object_type=x_type,
                                    join_object_type="swbundle",
                                    join_search_attr="uuid",
                                    join_search_val=swbundle_uuid,
                                    join_attribute=x_attr,
                                    attribute="uuid",
                                    value="*",
                                    max_results=max_members,
                                    return_query_count=True,
                                    return_attributes=['name', 'enabled'])
            x_members = []
            for x_uuid in x_result:
                x_name = x_result[x_uuid]['name']
                x_enabled = x_result[x_uuid]['enabled'][0]
                if not x_enabled:
                    x_name = f"{x_name} (D)"
                x_members.append(x_name)
                if len(x_members) == max_members:
                    if x_count > max_members:
                        msg = _("({processed} of {total} total)")
                        msg = msg.format(processed=len(x_members), total=x_count)
                        x_members.append(msg)
                    break
            row.append("\n".join(x_members))
        if "policies" in output_fields:
            if check_acl("view:policies") \
            or check_acl("assign:policy") \
            or check_acl("remove:policy"):
                policies_string = get_policies_string(object_type="swbundle",
                                                    object_uuid=swbundle_uuid,
                                                    max_policies=max_policies)
                row.append(policies_string)
            else:
                row.append("-")
        if "inherit" in output_fields:
            if check_acl("view:acl_inheritance") \
            or check_acl("enable:acl_inheritance") \
            or check_acl("disable:acl_inheritance"):
                if acl_inheritance_enabled:
                    acl_inheritance_string = "Enabled"
                else:
                    acl_inheritance_string = "Disabled"
                row.append(acl_inheritance_string)
            else:
                row.append("-")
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
        entry = {
                'uuid'              : swbundle_uuid,
                'name'              : swbundle_name,
                'row'               : row,
                }
        _result.append(entry)
    return _result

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

from otpme.lib import config
from otpme.lib import backend
from otpme.lib.cli import HIDDEN
from otpme.lib.cli import ListValue
from otpme.lib.cli import register_cli
from otpme.lib.cli import get_unit_string
from otpme.lib.cli import get_policies_string
from otpme.lib.classes.host import get_acls
from otpme.lib.classes.host import get_value_acls
from otpme.lib.classes.role import get_roles as _get_roles

from otpme.lib.exceptions import *

table_headers = [
                "host",
                "unit",
                "status",
                "roles",
                "roles (m)",
                "groups (m)",
                "tokens",
                "accessgroups (m)",
                "sync_users",
                "sync_groups",
                "sync_roles",
                "logins",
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
                        'description',
                        'accessgroup',
                        'logins_limited',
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
    register_cli(name="host",
                table_headers=table_headers,
                return_attributes=return_attributes,
                row_getter=row_getter,
                write_acls=write_acls,
                read_acls=read_acls,
                max_len=30)

def row_getter(realm, site, host_order, host_data, acls, object_type=None,
    limit=None, max_roles=5, max_tokens=5, max_sync_users=5, max_sync_groups=5,
    max_sync_roles=5, max_policies=5, output_fields=None, acl_checker=None,
    **kwargs):
    """ Build table rows for hosts. """
    if output_fields is None:
        output_fields = []
    _result = []
    if limit is None:
        if len(host_order) == 1:
            limit = 30
    if limit is not None:
        max_roles = limit
        max_tokens = limit
        max_sync_users = limit
        max_sync_groups = limit
        max_sync_roles = limit
        max_policies = limit
    for host_uuid in host_order:
        row = []
        host_name = host_data[host_uuid]['name']
        try:
            enabled = host_data[host_uuid]['enabled'][0]
        except Exception:
            enabled = False
        try:
            unit_uuid = host_data[host_uuid]['unit'][0]
        except Exception:
            unit_uuid = None
        try:
            logins_limited = host_data[host_uuid]['logins_limited'][0]
        except Exception:
            logins_limited = False
        try:
            description = host_data[host_uuid]['description'][0]
        except Exception:
            description = None
        try:
            acl_inheritance_enabled = host_data[host_uuid]['acl_inheritance_enabled'][0]
        except Exception:
            acl_inheritance_enabled = False

        # Get object ACLs.
        try:
            host_acls = acls[host_uuid]
        except Exception:
            host_acls = {}

        # Get ACL checker.
        check_acl = acl_checker(host_acls)

        row = []
        # Hostname.
        if "host" in output_fields:
            row.append(host_name)
        # Unit.
        if "unit" in output_fields:
            unit_string = get_unit_string(unit_uuid)
            row.append(unit_string)
        # Status.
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
                row.append(HIDDEN)
        # Roles/Tokens.
        get_roles = False
        role_access = False
        if "roles" in output_fields:
            processed_tokens = []
            if check_acl("view:roles"):
                role_access = True
                get_roles = True
        if get_roles:
            member_roles = []
            return_attrs = ['name', 'enabled', 'site']
            roles_count, roles_result = backend.search(object_type="role",
                                                attribute="uuid",
                                                value="*",
                                                join_object_type=object_type,
                                                join_search_attr="uuid",
                                                join_search_val=host_uuid,
                                                join_attribute="role",
                                                order_by="name",
                                                max_results=max_roles,
                                                return_query_count=True,
                                                return_attributes=return_attrs)
            for role_uuid in roles_result:
                role_site = roles_result[role_uuid]['site']
                role_name = roles_result[role_uuid]['name']
                role_enabled = roles_result[role_uuid]['enabled'][0]
                role_status_string = ""
                if not role_enabled:
                    role_status_string = " (D)"
                if role_site == config.site:
                    role_string = f"{role_name}{role_status_string}"
                else:
                    role_string = f"{role_name} ({role_site}){role_status_string}"
                member_roles.append(role_string)

                processed_roles = len(member_roles)
                if processed_roles == max_roles:
                    if roles_count > max_roles:
                        msg = _("({processed_roles} of {roles_count} roles total)")
                        msg = msg.format(processed_roles=processed_roles, roles_count=roles_count)
                        x = msg
                        member_roles.append(x)
                    break
            row.append(ListValue(member_roles))
        elif "roles" in output_fields:
            if role_access:
                row.append("")
            else:
                row.append(HIDDEN)
        # The other direction: roles and groups that hold this host.
        # The columns above say what the host holds.
        for field, member_type, find_acl in [
                            ("roles (m)", "role", "find:roles"),
                            ("groups (m)", "group", "find:groups"),
                            ]:
            if field not in output_fields:
                continue
            if not check_acl(find_acl):
                row.append(HIDDEN)
                continue
            return_attrs = ['name', 'enabled', 'site']
            member_count, member_result = backend.search(
                                            object_type=member_type,
                                            attribute=object_type,
                                            value=host_uuid,
                                            order_by="name",
                                            max_results=max_roles,
                                            return_query_count=True,
                                            return_attributes=return_attrs)
            member_strings = []
            for member_uuid in member_result:
                member_site = member_result[member_uuid]['site']
                member_name = member_result[member_uuid]['name']
                member_enabled = member_result[member_uuid]['enabled'][0]
                member_status_string = ""
                if not member_enabled:
                    member_status_string = " (D)"
                if member_site == config.site:
                    member_string = f"{member_name}{member_status_string}"
                else:
                    member_string = f"{member_name} ({member_site}){member_status_string}"
                member_strings.append(member_string)
                if len(member_strings) == max_roles:
                    if member_count > max_roles:
                        msg = _("({shown} of {total} total)")
                        msg = msg.format(shown=len(member_strings),
                                        total=member_count)
                        member_strings.append(msg)
                    break
            row.append(ListValue(member_strings))
        # Tokens.
        get_tokens = False
        token_access = False
        if "tokens" in output_fields:
            if check_acl("view:tokens"):
                token_access = True
                get_tokens = True
        if get_tokens:
            host_tokens = []
            return_attrs = ['rel_path', 'enabled']
            host_tokens_count, \
            host_tokens_result = backend.search(object_type="token",
                                                attribute="uuid",
                                                value="*",
                                                join_object_type=object_type,
                                                join_search_attr="uuid",
                                                join_search_val=host_uuid,
                                                join_attribute="token",
                                                order_by="rel_path",
                                                max_results=max_tokens,
                                                return_query_count=True,
                                                return_attributes=return_attrs)
            for token_uuid in host_tokens_result:
                if len(processed_tokens) >= max_tokens:
                    break
                token_rel_path = host_tokens_result[token_uuid]['rel_path']
                token_enabled = host_tokens_result[token_uuid]['enabled'][0]
                token_string = token_rel_path
                if not token_enabled:
                    token_string += " (D)"
                host_tokens.append(token_string)
                processed_tokens.append(token_uuid)

            if host_tokens_count > max_tokens:
                msg = _("({tokens_len} of {host_tokens_count} tokens total)")
                msg = msg.format(tokens_len=len(processed_tokens), host_tokens_count=host_tokens_count)
                x = msg
                host_tokens.append(x)

            row.append(ListValue(host_tokens))
        elif "tokens" in output_fields:
            if token_access:
                row.append("")
            else:
                row.append(HIDDEN)
        # Accessgroups.
        if "accessgroups (m)" in output_fields:
            if check_acl("view:accessgroups"):
                # A host is granted access by the accessgroups it is a
                # member of and by the ones its roles are in (see
                # AccessGroup.is_assigned_host()). The latter are shown
                # in brackets.
                host_roles = backend.search(object_type="role",
                                            attribute="host",
                                            value=host_uuid,
                                            return_type="uuid")
                all_host_roles = list(host_roles)
                for uuid in host_roles:
                    parent_roles = _get_roles(role_uuid=uuid,
                                            parent=True,
                                            recursive=True,
                                            return_type="uuid")
                    for x in parent_roles:
                        if x in all_host_roles:
                            continue
                        all_host_roles.append(x)
                return_attrs = ['name', 'site', 'enabled']
                host_ags = backend.search(object_type="accessgroup",
                                        attribute="host",
                                        value=host_uuid,
                                        return_attributes=return_attrs)
                role_ags = {}
                if all_host_roles:
                    role_ags = backend.search(object_type="accessgroup",
                                            attribute="role",
                                            values=all_host_roles,
                                            return_attributes=return_attrs)
                ag_strings = []
                all_ags = list(host_ags)
                for ag_uuid in role_ags:
                    if ag_uuid in host_ags:
                        continue
                    all_ags.append(ag_uuid)
                for ag_uuid in all_ags:
                    if ag_uuid in host_ags:
                        ag_data = host_ags
                    else:
                        ag_data = role_ags
                    ag_name = ag_data[ag_uuid]['name']
                    ag_site = ag_data[ag_uuid]['site']
                    try:
                        ag_enabled = ag_data[ag_uuid]['enabled'][0]
                    except Exception:
                        ag_enabled = False
                    if ag_site == config.site:
                        ag_string = ag_name
                    else:
                        ag_string = f"{ag_site}/{ag_name}"
                    if not ag_enabled:
                        ag_string = f"{ag_string} (D)"
                    if ag_uuid not in host_ags:
                        ag_string = f"({ag_string})"
                    ag_strings.append(ag_string)
                row.append(ListValue(ag_strings))
            else:
                row.append(HIDDEN)
        # Sync users.
        get_sync_users = False
        user_access = False
        processed_users = []
        if "sync_users" in output_fields:
            if check_acl("view:sync_users"):
                user_access = True
                get_sync_users = True
        if get_sync_users:
            host_users = []
            return_attrs = ['name', 'enabled']
            host_users_count, \
            host_users_result = backend.search(object_type="user",
                                                attribute="uuid",
                                                value="*",
                                                join_object_type=object_type,
                                                join_search_attr="uuid",
                                                join_search_val=host_uuid,
                                                join_attribute="sync_user",
                                                order_by="rel_path",
                                                max_results=max_sync_users,
                                                return_query_count=True,
                                                return_attributes=return_attrs)
            for user_uuid in host_users_result:
                if len(processed_users) >= max_sync_users:
                    break
                user_name = host_users_result[user_uuid]['name']
                user_enabled = host_users_result[user_uuid]['enabled'][0]
                user_string = user_name
                if not user_enabled:
                    user_string += " (D)"
                host_users.append(user_string)
                processed_users.append(user_uuid)

            if host_users_count > max_sync_users:
                msg = _("({users_len} of {users_count} users total)")
                msg = msg.format(users_len=len(processed_users), users_count=host_users_count)
                x = msg
                host_users.append(x)

            row.append(ListValue(host_users))
        elif "sync_users" in output_fields:
            if user_access:
                row.append("")
            else:
                row.append(HIDDEN)
        # Sync groups.
        get_sync_groups = False
        group_access = False
        processed_groups = []
        if "sync_groups" in output_fields:
            if check_acl("view:sync_groups"):
                group_access = True
                get_sync_groups = True
        if get_sync_groups:
            host_groups = []
            return_attrs = ['name', 'enabled']
            host_groups_count, \
            host_groups_result = backend.search(object_type="group",
                                                attribute="uuid",
                                                value="*",
                                                join_object_type=object_type,
                                                join_search_attr="uuid",
                                                join_search_val=host_uuid,
                                                join_attribute="sync_group",
                                                order_by="rel_path",
                                                max_results=max_sync_groups,
                                                return_query_count=True,
                                                return_attributes=return_attrs)
            for group_uuid in host_groups_result:
                if len(processed_groups) >= max_sync_groups:
                    break
                group_name = host_groups_result[group_uuid]['name']
                group_enabled = host_groups_result[group_uuid]['enabled'][0]
                group_string = group_name
                if not group_enabled:
                    group_string += " (D)"
                host_groups.append(group_string)
                processed_groups.append(group_uuid)

            if host_groups_count > max_sync_groups:
                msg = _("({processed_groups} of {groups_count} groups total)")
                msg = msg.format(processed_groups=len(processed_groups), groups_count=host_groups_count)
                x = msg
                host_groups.append(x)

            row.append(ListValue(host_groups))
        elif "sync_groups" in output_fields:
            if group_access:
                row.append("")
            else:
                row.append(HIDDEN)
        # Sync roles.
        if "sync_roles" in output_fields:
            if check_acl("view:sync_roles"):
                host_roles = []
                return_attrs = ['name', 'site', 'enabled']
                host_roles_count, \
                host_roles_result = backend.search(object_type="role",
                                                attribute="uuid",
                                                value="*",
                                                join_object_type=object_type,
                                                join_search_attr="uuid",
                                                join_search_val=host_uuid,
                                                join_attribute="sync_role",
                                                order_by="rel_path",
                                                max_results=max_sync_roles,
                                                return_query_count=True,
                                                return_attributes=return_attrs)
                for role_uuid in host_roles_result:
                    role_data = host_roles_result[role_uuid]
                    role_string = role_data['name']
                    # A sync role may be of another site.
                    if role_data['site'] != site:
                        role_string = f"{role_data['site']}/{role_string}"
                    if not role_data['enabled'][0]:
                        role_string += " (D)"
                    host_roles.append(role_string)
                if host_roles_count > max_sync_roles:
                    msg = _("({processed_roles} of {roles_count} roles total)")
                    msg = msg.format(processed_roles=len(host_roles), roles_count=host_roles_count)
                    host_roles.append(msg)
                row.append(ListValue(host_roles))
            else:
                row.append(HIDDEN)
        # Logins limited.
        if "logins" in output_fields:
            if check_acl("view:logins_limited") \
            or check_acl("limit_logins") \
            or check_acl("unlimit_logins"):
                if logins_limited:
                    row.append(_("Limited"))
                else:
                    row.append(_("Unlimited"))
            else:
                row.append(HIDDEN)
        # Policies.
        if "policies" in output_fields:
            if check_acl("view:policies") \
            or check_acl("assign:policy") \
            or check_acl("remove:policy"):
                policies_string = get_policies_string(object_type=object_type,
                                                    object_uuid=host_uuid,
                                                    max_policies=max_policies)
                row.append(policies_string)
            else:
                row.append(HIDDEN)
        # Inherit.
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
                row.append(HIDDEN)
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
                row.append(HIDDEN)
        # Build row entry.
        entry = {
                'uuid'              : host_uuid,
                'name'              : host_name,
                'row'               : row,
                }
        _result.append(entry)
    return _result

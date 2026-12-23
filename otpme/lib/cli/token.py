# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
import os
import importlib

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
from otpme.lib.cli import get_policies_string
from otpme.lib.cli import get_auth_script_string
from otpme.lib.classes.user import user_failcount
from otpme.lib.classes.user import user_is_blocked
from otpme.lib.classes.token import get_acls
from otpme.lib.classes.token import get_value_acls
from otpme.lib.classes.role import get_roles as _get_roles

from otpme.lib.exceptions import *

search_attribute="rel_path"

table_headers = [
            "token",
            "type",
            "status",
            "offline",
            "keep",
            "roles",
            "accessgroups",
            "groups",
            "scopes",
            "authscript",
            "policies",
            "inherit",
            "description",
            ]

# Columns that are set on few tokens and only widen the table. Shown
# with "otpme-token show --fields +authscript,+inherit".
optional_fields = [
                "authscript",
                "inherit",
                ]

REGISTER_BEFORE = []
REGISTER_AFTER = ["otpme.lib.filetools"]

def register():
    return_attributes = [
                        'name',
                        'policy',
                        'enabled',
                        'token_type',
                        'owner_uuid',
                        'auth_script',
                        'description',
                        'keep_session',
                        'allow_offline',
                        'auth_script_enabled',
                        'acl_inheritance_enabled',
                        ]
    read_acls, write_acls = get_acls(split=True)
    read_value_acls, write_value_acls = get_value_acls(split=True)
    for acl in read_value_acls:
        for x in read_value_acls[acl]:
            x_acl = f"{acl}:{x}"
            if x_acl in read_acls:
                continue
            read_acls.append(x_acl)
    for acl in write_value_acls:
        for x in write_value_acls[acl]:
            x_acl = f"{acl}:{x}"
            if x_acl in write_acls:
                continue
            write_acls.append(x_acl)
    for sub_type in config.get_sub_object_types("token"):
        x_module_path = f"otpme.lib.token.{sub_type}.{sub_type}"
        x_module = importlib.import_module(x_module_path)
        x_get_acls = getattr(x_module, "get_acls")
        x_get_value_acls = getattr(x_module, "get_value_acls")
        x_read_acls, x_write_acls = x_get_acls(split=True)
        read_acls += x_read_acls
        write_acls += x_write_acls
        x_read_value_acls, x_write_value_acls = x_get_value_acls(split=True)
        for acl in x_read_value_acls:
            for x in x_read_value_acls[acl]:
                x_acl = f"{acl}:{x}"
                if x_acl in read_acls:
                    continue
                read_acls.append(x_acl)
        for acl in x_write_value_acls:
            for x in x_write_value_acls[acl]:
                x_acl = f"{acl}:{x}"
                if x_acl in write_acls:
                    continue
                write_acls.append(x_acl)
    # Remove duplicates.
    read_acls = set(read_acls)
    write_acls = set(write_acls)
    register_cli(name="token",
                id_attr="rel_path",
                table_headers=table_headers,
                optional_fields=optional_fields,
                return_attributes=return_attributes,
                row_getter=row_getter,
                write_acls=write_acls,
                read_acls=read_acls,
                search_attribute=search_attribute,
                search_regex_getter=search_regex_getter,
                max_len=10)

def search_regex_getter(show_all=False):
    """ Get default token search regex. """
    if show_all:
        search_regex = "*"
        return search_regex
    # If we got no search regex we only show tokens of the logged in user.
    try:
        login_user = backend.get_object(object_type="user",
                            uuid=config.auth_token.owner_uuid)
        search_regex = f"{login_user.name}/*"
    except Exception:
        search_regex = None
    return search_regex

def row_getter(realm, site, token_order, token_data, acls, id_attr=None,
    limit=None, output_fields=None, acl_checker=None, max_roles=5,
    max_scopes=5, max_policies=5, **kwargs):
    """ Build table rows for tokens. """
    if output_fields is None:
        output_fields = []
    _result = []
    if limit is None:
        if len(token_order) == 1:
            limit = 30
    if limit is not None:
        max_roles = limit
        max_scopes = limit
        max_policies = limit
    # The site this node is of, whose failed logins it has. Not
    # config.site/realm: --api -s/-r set those to the ones asked for.
    try:
        node_realm = config.host_data['realm']
        node_site = config.host_data['site']
    except Exception:
        node_realm = None
        node_site = None
    if not node_realm or not node_site:
        node_realm = config.realm
        node_site = config.site
    for token_uuid in token_order:
        row = []
        _id_attr = token_data[token_uuid][id_attr]
        token_name = token_data[token_uuid]['name']
        enabled = token_data[token_uuid]['enabled'][0]
        token_type = token_data[token_uuid]['token_type'][0]
        owner_uuid = token_data[token_uuid]['owner_uuid'][0]
        try:
            policies = token_data[token_uuid]['policy']
        except Exception:
            policies = None
        try:
            auth_script_uuid  = token_data[token_uuid]['auth_script'][0]
        except Exception:
            auth_script_uuid = None
        try:
            auth_script_enabled = token_data[token_uuid]['auth_script_enabled'][0]
        except Exception:
            auth_script_enabled = None
        try:
            description = token_data[token_uuid]['description'][0]
        except Exception:
            description = None
        try:
            keep_session = token_data[token_uuid]['keep_session'][0]
        except Exception:
            keep_session = None
        try:
            allow_offline = token_data[token_uuid]['allow_offline'][0]
        except Exception:
            allow_offline = None
        try:
            acl_inheritance_enabled = token_data[token_uuid]['acl_inheritance_enabled'][0]
        except Exception:
            acl_inheritance_enabled = False

        # Get object ACLs.
        try:
            token_acls = acls[token_uuid]
        except Exception:
            token_acls = {}

        # Get ACL checker.
        check_acl = acl_checker(token_acls)

        # Get token owner name.
        owner_name = None
        default_token = None
        return_attrs = ['name', 'default_token']
        owner_result = backend.search(object_type="user",
                                    attribute="uuid",
                                    value=owner_uuid,
                                    return_attributes=return_attrs)
        if owner_result:
            try:
                owner_name = owner_result[owner_uuid]['name'][0]
            except KeyError:
                pass
            try:
                default_token = owner_result[owner_uuid]['default_token'][0]
            except KeyError:
                pass

        # Tokenname.
        if "token" in output_fields:
            if not owner_name:
                msg = _("{id_attr} (orphan)")
                msg = msg.format(id_attr=_id_attr)
                _id_attr = msg
            if default_token:
                if token_uuid == default_token:
                    _id_attr = _id_attr + "*"
            row.append(_id_attr)
        # Token type.
        if "type" in output_fields:
            row.append(token_type)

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
        # Offline status.
        if "offline" in output_fields:
            if check_acl("view:offline_status") \
            or check_acl("enable:offline") \
            or check_acl("disable:offline"):
                if allow_offline:
                    row.append(_("Enabled"))
                else:
                    row.append(_("Disabled"))
            else:
                row.append(HIDDEN)
        # Session keep status.
        if "keep" in output_fields:
            if check_acl("view:session_keep") \
            or check_acl("enable:session_keep") \
            or check_acl("disable:session_keep"):
                if keep_session:
                    row.append(_("Enabled"))
                else:
                    row.append(_("Disabled"))
            else:
                row.append(HIDDEN)

        get_roles = False
        show_roles = False
        if "roles" in output_fields:
            if check_acl("view:roles"):
                get_roles = True
                show_roles = True
        get_accessgroups = False
        show_accessgroups = False
        if "accessgroups" in output_fields:
            if check_acl("view:accessgroups"):
                get_roles = True
                get_accessgroups = True
                show_accessgroups = True

        roles_result = {}
        if get_roles:
            #return_attributes = ['name', 'site']
            #roles_result = backend.search(object_type="role",
            #                        attribute="token",
            #                        value=token_uuid,
            #                        return_attributes=return_attributes)
            token_roles = backend.search(object_type="role",
                                    attribute="token",
                                    value=token_uuid,
                                    return_type="uuid")
            return_attributes = ['name', 'site']
            all_token_roles = list(token_roles)
            for uuid in list(token_roles):
                role_roles = _get_roles(role_uuid=uuid,
                                        parent=True,
                                        recursive=True,
                                        return_type="uuid")
                for x in role_roles:
                    # Against all_token_roles, not token_roles: a role
                    # above several of the tokens roles is reached once
                    # per path and was listed that often.
                    if x in all_token_roles:
                        continue
                    all_token_roles.append(x)
            if all_token_roles:
                roles_result = backend.search(object_type="role",
                                        attribute="uuid",
                                        values=all_token_roles,
                                        return_attributes=return_attributes)

        if get_accessgroups:
            return_attributes = ['name', 'site', 'enabled']
            accessgroups_result = backend.search(object_type="accessgroup",
                                                attribute="token",
                                                value=token_uuid,
                                                return_attributes=return_attributes)
            role_ags_result = {}
            if roles_result:
                role_ags_result = backend.search(object_type="accessgroup",
                                                attribute="role",
                                                values=list(roles_result),
                                                return_attributes=return_attributes)
        # Roles.
        if show_roles:
            roles_count = len(all_token_roles)
            processed_roles = 0
            token_roles_string = []
            for role_uuid in all_token_roles:
                role_name = roles_result[role_uuid]['name']
                role_site = roles_result[role_uuid]['site']
                # "<name> (<site>)" like every other show table. The
                # "<site>/<name>" this used to print reads like an
                # identifier, and one it is not.
                if role_site != config.site:
                    role_path = f"{role_name} ({role_site})"
                else:
                    role_path = role_name
                if role_uuid not in token_roles:
                    role_path = f"({role_path})"
                token_roles_string.append(role_path)
                processed_roles += 1
                if processed_roles == max_roles:
                    msg = _("({processed_roles} of {roles_count} roles total)")
                    msg = msg.format(processed_roles=processed_roles, roles_count=roles_count)
                    x = msg
                    token_roles_string.append(x)
                    break
            row.append(ListValue(token_roles_string))
        elif "roles" in output_fields:
            row.append(HIDDEN)

        # Accessgroups.
        if show_accessgroups:
            # A group the token has directly and through a role is in
            # both results. Direct ones first, so the brackets come last.
            all_ags = list(accessgroups_result)
            for group_uuid in role_ags_result:
                if group_uuid in all_ags:
                    continue
                all_ags.append(group_uuid)
            group_strings = []
            for group_uuid in all_ags:
                if group_uuid in role_ags_result:
                    ag_data = role_ags_result
                else:
                    ag_data = accessgroups_result
                group_status_string = None
                group_name = ag_data[group_uuid]['name']
                group_site = ag_data[group_uuid]['site']
                group_enabled = ag_data[group_uuid]['enabled']
                if not group_enabled:
                    group_status_string = " (D)"
                else:
                    # Failed logins are counted on the site of the
                    # accessgroup, and only its nodes have them: so only
                    # for groups of the site this node is of. Not
                    # config.site, which --api -s sets to the site
                    # asked for, the token's site.
                    if group_site == node_site:
                        if user_is_blocked(user_uuid=owner_uuid,
                                        access_group=group_name,
                                        realm=node_realm,
                                        site=node_site):
                            group_status_string = " (B)"
                        else:
                            group_failcount = user_failcount(owner_uuid,
                                                            group_name,
                                                            realm=node_realm,
                                                            site=node_site)
                            if group_failcount > 0:
                                group_status_string = f" ({group_failcount})"
                            else:
                                group_status_string = ""

                if group_site == config.site:
                    group_string = group_name
                else:
                    group_string = f"{group_name} ({group_site})"

                if group_status_string:
                    group_string = f"{group_string}{group_status_string}"

                if group_uuid in role_ags_result:
                    group_string = f"({group_string})"

                group_strings.append(group_string)

            row.append(ListValue(group_strings))
        elif "accessgroups" in output_fields:
            row.append(HIDDEN)

        # Groups.
        if "groups" in output_fields:
            if check_acl("view:groups"):
                return_attributes = ['name', 'site', 'enabled']
                groups_result = backend.search(object_type="group",
                                            attribute="token",
                                            value=token_uuid,
                                            return_attributes=return_attributes)
                role_groups_result = {}
                if roles_result:
                    role_groups_result = backend.search(object_type="group",
                                                attribute="role",
                                                values=list(roles_result),
                                                return_attributes=return_attributes)
                group_strings = []
                all_groups = list(groups_result)
                for group_uuid in role_groups_result:
                    if group_uuid in all_groups:
                        continue
                    all_groups.append(group_uuid)
                for group_uuid in all_groups:
                    if group_uuid in groups_result:
                        group_data = groups_result
                    else:
                        group_data = role_groups_result
                    group_name = group_data[group_uuid]['name']
                    group_site = group_data[group_uuid]['site']
                    group_enabled = group_data[group_uuid]['enabled']
                    if not group_enabled:
                        group_status_string = " (D)"
                    else:
                        group_status_string = ""

                    # The direct branch used to drop the site entirely,
                    # so a group of another site was shown as if it were
                    # ours.
                    if group_site != config.site:
                        group_string = f"{group_name} ({group_site})"
                    else:
                        group_string = group_name
                    group_string = f"{group_string}{group_status_string}"
                    if group_uuid in role_groups_result:
                        group_string = f"({group_string})"
                    group_strings.append(group_string)
                row.append(ListValue(group_strings))
            else:
                row.append(HIDDEN)
        # Scopes.
        if "scopes" in output_fields:
            if check_acl("view:scopes"):
                return_attributes = ['name', 'site', 'enabled']
                scopes_result = backend.search(object_type="scope",
                                            attribute="token",
                                            value=token_uuid,
                                            return_attributes=return_attributes)
                role_scopes_result = {}
                if roles_result:
                    role_scopes_result = backend.search(object_type="scope",
                                                attribute="role",
                                                values=list(roles_result),
                                                return_attributes=return_attributes)
                scope_strings = []
                # A set() would drop the duplicates too, but it also
                # drops the order: the column came out differently
                # sorted from one mgmtd to the next.
                all_scopes = list(scopes_result)
                for scope_uuid in role_scopes_result:
                    if scope_uuid in all_scopes:
                        continue
                    all_scopes.append(scope_uuid)
                scopes_count = len(all_scopes)
                for scope_uuid in all_scopes:
                    if scope_uuid in scopes_result:
                        scope_data = scopes_result
                    else:
                        scope_data = role_scopes_result
                    scope_name = scope_data[scope_uuid]['name']
                    scope_site = scope_data[scope_uuid]['site']
                    scope_enabled = scope_data[scope_uuid]['enabled']
                    if not scope_enabled:
                        scope_status_string = " (D)"
                    else:
                        scope_status_string = ""

                    # Same as the groups above: the direct branch used
                    # to drop the site.
                    if scope_site != config.site:
                        scope_string = f"{scope_name} ({scope_site})"
                    else:
                        scope_string = scope_name
                    scope_string = f"{scope_string}{scope_status_string}"
                    if scope_uuid in role_scopes_result:
                        scope_string = f"({scope_string})"
                    processed_scopes = len(scope_strings)
                    if processed_scopes >= max_scopes:
                        msg = _("({processed_scopes} of {scopes_count} scopes total)")
                        msg = msg.format(processed_scopes=processed_scopes, scopes_count=scopes_count)
                        scope_strings.append(msg)
                        break
                    scope_strings.append(scope_string)
                row.append(ListValue(scope_strings))
            else:
                row.append(HIDDEN)
        # Authscript.
        if "authscript" in output_fields:
            if check_acl("view:auth_script") \
            or check_acl("enable:auth_script") \
            or check_acl("disable:auth_script"):
                if token_type == "otp_push" or "script_" in token_type:
                    row.append("N/A")
                else:
                    if auth_script_uuid:
                        auth_script_string = get_auth_script_string(auth_script_uuid)
                        if not auth_script_enabled:
                            auth_script_string = f"{auth_script_string} (d)"
                    else:
                        auth_script_string = ""
                    row.append(auth_script_string)
            else:
                row.append(HIDDEN)
        # Policies.
        if "policies" in output_fields:
            if check_acl("view:policies") \
            or check_acl("assign:policy") \
            or check_acl("remove:policy"):
                policies_string = ""
                if policies:
                    policies_string = get_policies_string(object_type="token",
                                                        object_uuid=token_uuid,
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
                    acl_inheritance_string = _("Enabled")
                else:
                    acl_inheritance_string = _("Disabled")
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
        entry = {
                'uuid'  : token_uuid,
                'name'  : token_name,
                'row'   : row,
                }
        _result.append(entry)
    return _result

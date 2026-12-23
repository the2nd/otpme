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

from . import register_cmd_help

def register():
    register_cmd_help(command="role", help_dict=cmd_help)

cmd_help = {
    '_need_command'             : True,
    '_include_global_opts'      : True,
    '_usage_help'               : _("Usage: otpme-role {command} [role]"),
    # The commands of the REST API (restd, see otpme/lib/rest).
    '_rest_commands'            : [
                                    'show', 'list', 'add', 'del', 'enable',
                                    'disable', 'rename', 'move', 'touch',
                                    'description', 'info', 'show_info',
                                    'get_config', 'show_config', 'show_oid',
                                    'show_uuid', 'changelog', 'auto_disable',
                                    'auto_delete', 'remove_orphans',
                                    'add_acl', 'del_acl', 'add_policy',
                                    'remove_policy', 'list_policies',
                                    'add_token', 'remove_token', 'add_role',
                                    'remove_role', 'add_host', 'remove_host',
                                    'add_device', 'remove_device',
                                    'add_dynamic_group',
                                    'remove_dynamic_group', 'add_sync_user',
                                    'remove_sync_user', 'list_auto_remove',
                                    'list_sync_users', 'list_users',
                                    'list_tokens', 'list_roles',
                                    'list_hosts', 'list_devices',
                                    'list_dynamic_groups', 'find_roles',
                                    'find_accessgroups', 'find_groups',
                                    'find_clients', 'find_hosts',
                                    'find_nodes', 'find_vlans',
                                    'find_scopes', 'find_shares',
                                ],
    # The REST commands that answer with a list in "data" too. show: a
    # dict a row, without an object only (with one it is the config).
    '_rest_data'                : [
                                    'show', 'list',
                                    'list_policies', 'list_sync_users',
                                    'list_users', 'list_tokens', 'list_roles',
                                    'list_hosts', 'list_devices',
                                    'list_dynamic_groups', 'find_roles',
                                    'find_accessgroups', 'find_groups',
                                    'find_clients', 'find_hosts', 'find_nodes',
                                    'find_vlans', 'find_scopes', 'find_shares',
                                ],

    'show'      : {
                    '_cmd_usage_help' : _('Usage: otpme-role show [--policy-limit <limit>] [--token-limit <limit>] [--role-limit <limit>] [--accessgroup-limit <limit>] [--group-limit <limit>] [--scope-limit <limit>] [--fields <field1,field2,field3>] [-z <size_limit>] [-a] [--limit <limit>] [--sort-by <attribute>] [--reverse] [--raw] [--csv] [--csv-sep <separator>] [role]'),
                    'cmd'   :   '--fields :"output_fields": -z :max_len: --sort-by :"sort_by": --reverse :reverse=True: -a :show_all=True: --raw :header=False: --csv :csv=True: --csv-sep :"csv_sep": --limit :limit: --token-limit :max_tokens: --role-limit :max_roles: --accessgroup-limit :max_ags: --group-limit :max_groups: --policy-limit :max_policies: --scope-limit :max_scopes: [|object|]',
                    '_help' :   {
                                    'cmd'                           : _('Show role(s)'),
                                    '-a'                            : _('Show all roles.'),
                                    '-z <limit>'                    : _('Limit output size'),
                                    '--fields f1,f2,f3'             : _('Output only given fields'),
                                    '--reverse'                     : _('Reverse the output order.'),
                                    '--sort-by <attribute>'         : _('Sort output by <attribute>.'),
                                    '--raw'                         : _('Output table without any headers/borders.'),
                                    '--csv'                         : _('Output table as CSV.'),
                                    '--csv-sep <separator>'         : _('Separator between the CSV columns.'),
                                    '--token-limit <limit>'         : _('Output <limit> member tokens.'),
                                    '--role-limit <limit>'          : _('Output <limit> member roles.'),
                                    '--accessgroup-limit <limit>'   : _('Output <limit> member accessgroups.'),
                                    '--group-limit <limit>'         : _('Output <limit> member groups.'),
                                    '--scope-limit <limit>'         : _('Output <limit> scopes.'),
                                    '--policy-limit <limit>'        : _('Output <limit> assigned policies.'),
                                    '--limit <limit>'               : _('Limit number of items shown per object.'),
                                },
                },

    'list'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role list [--attribute attribute] [-a] [pattern]'),
                    'cmd'   :   '--attribute :"attribute": -a :show_all=True: ["search_regex"]',
                    '_help' :   {
                                    'cmd'                       : _('List roles.'),
                                    '-a'                        : _('List all roles.'),
                                    '--attribute <attribute>'   : _('Match the pattern against this attribute instead of the name.')
                                },
                },

    'add'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role add [--groups <group1,group2>] [--roles <role1,role2>] {role}'),
                    'cmd'   :   '--groups :[groups]: --roles :[roles]: <|object|>',
                    '_help' :   {
                                    'cmd'                           : _('Add new role'),
                                    '--groups <group1,group2>'      : _('Groups to add role to.'),
                                    '--roles <role1,role2>'         : _('Roles to add role to.'),
                                },
                },

    'del'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role del [--no-trash] {role}'),
                    'cmd'   :   '--no-trash :add_to_trash=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Delete role'),
                                    '--no-trash'            : _('Delete without moving the object to the trash.'),
                                },
                },

    'get_config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role get_config {role} {parameter}'),
                    'cmd'   :   '<|object|> <"parameter">',
                    '_help' :   {
                                    'cmd'                   : _('Get config parameter.'),
                                },
                },
    'show_oid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role show_oid [--full] {role}'),
                    'cmd'   :   '--full :full=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the OID of the object.'),
                                    '--full'                : _('Show the full OID.'),
                                },
                },
    'show_uuid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role show_uuid {role}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the UUID of the object.'),
                                },
                },
    'changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role changelog {role}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show object changelog.'),
                                },
                },
    'edit_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role edit_changelog {role} {entry_id} {comment}'),
                    'cmd'   :   '<|object|> <entry_id> <"comment">',
                    '_help' :   {
                                    'cmd'                   : _('Edit changelog entry comment.'),
                                },
                },
    'del_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role del_changelog {role} {entry_id}'),
                    'cmd'   :   '<|object|> <entry_id>',
                    '_help' :   {
                                    'cmd'                   : _('Remove changelog entry comment.'),
                                },
                },
    'clear_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role clear_changelog {role}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Clear object changelog.'),
                                },
                },

    'touch'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role touch {role}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Touch role (e.g. migrate).'),
                                },
                },

    'auto_disable'          : {
                    '_cmd_usage_help' : _('Usage: otpme-role auto_disable {role} {time}'),
                    'cmd'   :   '<|object|> <auto_disable>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto disable value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                },
                },

    'auto_delete'           : {
                    '_cmd_usage_help' : _('Usage: otpme-role auto_delete {role} {time}'),
                    'cmd'   :   '<|object|> <auto_delete>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto delete value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                },
                },

    'enable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role enable [--share-notify] [--no-share-notify] [--no-persist-mount] {role}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --no-persist-mount :persist_mount=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable role'),
                                    '--share-notify'        : _('Send notification to all online hosts on new share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on new share permissions.'),
                                    '--no-persist-mount'    : _('Do not persist new share mount on hosts.'),
                                },
                },

    'disable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role disable [--share-notify] [--no-share-notify] [--no-persist-mount] {role}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --no-persist-mount :persist_mount=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable role'),
                                    '--share-notify'        : _('Send notification to all online hosts on revoked share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on revoked share permissions.'),
                                    '--no-persist-mount'    : _('Keep persisted share mount on hosts (transient unmount only).'),
                                },
                },

    'rename'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role rename {role} {new_name}'),
                    'cmd'   :   '<|object|> <"new_name">',
                    '_help' :   {
                                    'cmd'                   : _('Rename role'),
                                },
                },

     'config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role config [-d] [-a] {role} {param} [value]'),
                    'cmd'   :   '-d :delete=True: -a :append=True: <|object|> <"parameter"> [value]',
                    '_help' :   {
                                    'cmd'                   : _('Add config parameter to role.'),
                                    '-a'                    : _('Append value to config parameter.'),
                                    '-d'                    : _('Delete config parameter.'),
                                },
                },

    'show_config'      : {
                    '_cmd_usage_help' : _('Usage: otpme-role show_config {role} [parameter]'),
                    'cmd'   :   '<|object|> ["parameter"]',
                    '_help' :   {
                                    'cmd'                   : _('Show role config parameters'),
                                },
                },

     'add_extension'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role add_extension {role} {extension}'),
                    'cmd'   :   '<|object|> <"extension">',
                    '_help' :   {
                                    'cmd'                   : _('Add extension to role'),
                                },
                },

     'remove_extension'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role remove_extension {role} {extension}'),
                    'cmd'   :   '<|object|> <"extension">',
                    '_help' :   {
                                    'cmd'                   : _('Remove extension from role'),
                                },
                },

     'add_attribute'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role add_attribute {role} {attribute}=[value]'),
                    'cmd'   :   '<|object|> <attribute>=[value]',
                    '_help' :   {
                                    'cmd'                   : _('Add (LDAP) attribute to role'),
                                },
                },

     'del_attribute'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role del_attribute {role} {attribute}=[value]'),
                    'cmd'   :   '<|object|> <attribute>=[value]',
                    '_help' :   {
                                    'cmd'                   : _('Delete (LDAP) attribute from role'),
                                },
                },

     'add_object_class'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role add_object_class {role} {object_class}'),
                    'cmd'   :   '<|object|> <"object_class">',
                    '_help' :   {
                                    'cmd'                   : _('Add (LDAP) object class to role'),
                                },
                },

     'del_object_class'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role del_object_class {role} {object_class}'),
                    'cmd'   :   '<|object|> <"object_class">',
                    '_help' :   {
                                    'cmd'                   : _('Delete (LDAP) object class from role'),
                                },
                },

     'show_ldif'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role show_ldif {role} [-a attribute1,attribute2]'),
                    'cmd'   :   '<|object|> -a :[attributes]:',
                    '_help' :   {
                                    'cmd'                   : _('Show LDIF representation of role'),
                                    '-a'                    : _('Show only given LDIF attributes'),
                                },
                },

    'add_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role add_acl {role} {role|token} {role_path|token_path} {acl[:value][,acl[:value]]}'),
                    'cmd'   :   '<|object|> <"owner_type"> <"owner_name"> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Add ACL to role'),
                                },
                },

    'del_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role del_acl {role} {acl[,acl]}'),
                    'cmd'   :   '<|object|> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Delete ACL from role'),
                                },
                },

     'list_acls'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role list_acls {role}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List ACLs set on this role.'),
                                },
                },


     'enable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role enable_acl_inheritance {role}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable ACL inheritance for role'),
                                },
                },


     'disable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role disable_acl_inheritance {role}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable ACL inheritance for role'),
                                },
                },

     'find_acls'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role find_acls {role}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Find ACLs this role holds on other objects.'),
                                },
                },

    'move'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role move [--keep-acls] {role} {unit}'),
                    'cmd'   :   '--keep-acls :keep_acls=True: <|object|> <"new_unit">',
                    '_help' :   {
                                    'cmd'                   : _('Change role\'s unit'),
                                    '--keep-acls'           : _('Keep object ACLs.')
                                },
                },


    'remove_orphans'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role remove_orphans {role}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Remove orphan UUIDs'),
                                },
                },


    'description'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role description {role} [description]'),
                    'cmd'   :   '<|object|> ["description"]',
                    '_help' :   {
                                    'cmd'                   : _('Set role description'),
                                },
                },

    'info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role info [--purpose <purpose>] [--language <language>] {role} [info]'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|> ["info"]',
                    '_help' :   {
                                    'cmd'                   : _('Set role info'),
                                    '--purpose <purpose>'   : _('Change info for purpose.'),
                                    '--language <lang>'     : _('Change info for language.'),
                                },
                },

    'dump_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role dump_info [--purpose <purpose>] [--language <language>] {role}'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Dump role info'),
                                    '--purpose <purpose>'   : _('Dump info for purpose.'),
                                    '--language <lang>'     : _('Dump info for language.'),
                                },
                },

    'show_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role show_info {role}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the languages that have an info'),
                                },
                },

    '_list_valid_object_classes'    : {
                    'cmd'   :   '<|object|>',
                },

    '_list_valid_attributes'    : {
                    'cmd'   :   '<|object|>',
                },

    '_show_object_classes'    : {
                    'cmd'   :   '<|object|>',
                },

    '_show_config'    : {
                    'cmd'   :   '<|object|>',
                },

    'export'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role export [--password <password>] {role}'),
                    'cmd'   :   '--password :"password": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Export role config to stdout'),
                                    '--password <password>' : _('Encrypt object config with password.'),
                                },
                },

    'add_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role add_policy {role} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add policy to role'),
                                },
                },

    'remove_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-role remove_policy {role} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove policy from role'),
                                },
                },

    'list_auto_remove'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role list_auto_remove {role}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List the members that are removed at a set time.'),
                                },
                },

    'add_token'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role add_token [-i tty,gui,ssh] [--no-auto-sign] [--sign --tags {tag1,tag2,...}] [--share-notify] [--no-share-notify] [--no-persist-mount] [--skip-portal-token] [--auto-remove <time>] {role} {token} [token_options]'),
                    'cmd'   :   '-i :[login_interfaces]: --no-auto-sign :auto_sign=False: --sign :sign=True: --tags :[tags]: --share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --no-persist-mount :persist_mount=False: --skip-portal-token :skip_portal_token=True: --auto-remove :"auto_remove": <|object|> <"token_path"> ["token_options"]',
                    '_help' :   {
                                    'cmd'                   : _('Add token to role.'),
                                    '-i <tty,gui,ssh>'      : _('Limit login to given interface(s).'),
                                    '--sign'                : _('Sign the object with default tags.'),
                                    '--tags <tag1,tag2>'    : _('Add tags to signature.'),
                                    '--share-notify'        : _('Send notification to all online hosts on new share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on new share permissions.'),
                                    '--no-persist-mount'    : _('Do not persist new share mount on hosts.'),
                                    '--skip-portal-token'   : _('Do not add the tokens the SSO portal manages along with an SSO token.'),
                                    '--auto-remove <time>'  : _('Remove the token again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_token'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role remove_token [--keep-sign] [--share-notify] [--no-share-notify] [--no-persist-mount] [--skip-portal-token] {role} {token}'),
                    'cmd'   :   '--keep-sign :keep_sign=True: --share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --no-persist-mount :persist_mount=False: --skip-portal-token :skip_portal_token=True: <|object|> <"token_path">',
                    '_help' :   {
                                    'cmd'                   : _('Remove token from role'),
                                    '--keep-sign'           : _('Do not remove any signature.'),
                                    '--share-notify'        : _('Send notification to all online hosts on revoked share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on revoked share permissions.'),
                                    '--no-persist-mount'    : _('Keep persisted share mount on hosts (transient unmount only).'),
                                    '--skip-portal-token'   : _('Do not remove the tokens the SSO portal manages along with an SSO token.'),
                                },
                },

    'add_role'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role add_role [--share-notify] [--no-share-notify] [--no-persist-mount] [--auto-remove <time>] {role} {role}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --no-persist-mount :persist_mount=False: --auto-remove :"auto_remove": <|object|> <"role_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add role to role'),
                                    '--share-notify'        : _('Send notification to all online hosts on new share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on new share permissions.'),
                                    '--no-persist-mount'    : _('Do not persist new share mount on hosts.'),
                                    '--auto-remove <time>'  : _('Remove the role again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_role'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role remove_role [--share-notify] [--no-share-notify] [--no-persist-mount] {role} {role}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --no-persist-mount :persist_mount=False: <|object|> <"role_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove role from role'),
                                    '--share-notify'        : _('Send notification to all online hosts on revoked share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on revoked share permissions.'),
                                    '--no-persist-mount'    : _('Keep persisted share mount on hosts (transient unmount only).'),
                                },
                },

    'add_host'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role add_host [--auto-remove <time>] {role} {host}'),
                    'cmd'   :   '--auto-remove :"auto_remove": <|object|> <"host_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add host to role'),
                                    '--auto-remove <time>'  : _('Remove the host again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_host'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role remove_host {role} {host}'),
                    'cmd'   :   '<|object|> <"host_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove host from role'),
                                },
                },

    'add_device'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role add_device [--auto-remove <time>] {role} {device}'),
                    'cmd'   :   '--auto-remove :"auto_remove": <|object|> <"device_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add device to role'),
                                    '--auto-remove <time>'  : _('Remove the device again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_device'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role remove_device {role} {device}'),
                    'cmd'   :   '<|object|> <"device_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove device from role'),
                                },
                },

    'add_dynamic_group'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role add_dynamic_group {role} {group_name}'),
                    'cmd'   :   '<|object|> <"group_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add dynamic group to role.'),
                                },
                },

    'remove_dynamic_group'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role remove_dynamic_group {role} {group_name}'),
                    'cmd'   :   '<|object|> <"group_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove dynamic group from role.'),
                                },
                },

    'add_sync_user'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role add_sync_user {role} {user}'),
                    'cmd'   :   '<|object|> <"user_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add sync user to role.'),
                                },
                },

    'remove_sync_user'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role remove_sync_user {role} {user}'),
                    'cmd'   :   '<|object|> <"user_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove sync user from role.'),
                                },
                },
    'list_sync_users'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role list_sync_users [--return-type <type>] {role}'),
                    'cmd'   :   '--return-type :"return_type": [|object|]',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                       : _('List sync users.'),
                                    '--return-type'             : _('Attribute to return.'),
                                },
                },
    'list_users'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role list_users [--return-type <type>] {role}'),
                    'cmd'   :   '--return-type :"return_type": [|object|]',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                       : _('List users.'),
                                    '--return-type'             : _('Attribute to return.'),
                                },
                },
    'list_tokens'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role list_tokens [--return-type <type>] [--token-types <hotp,totp>] {role}'),
                    'cmd'   :   '--return-type :"return_type": --token-types :[token_types]: [|object|]',
                    'ovals' :   {
                                'return_type'   : ['rel_path', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('List assigned tokens.'),
                                    '--return-type'             : _('Attribute to return.'),
                                    '--token-types <hotp,totp>' : _('Token types to list.'),
                                },
                },
    'list_roles'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role list_roles [-r] {role}'),
                    'cmd'   :   '-r :recursive=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List assigned roles.'),
                                    '-r'                    : _('List roles recursive.'),
                                },
                },
    'find_roles'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role find_roles [--return-type <return_type>] [-r] {role}'),
                    'cmd'   :   '--return-type :"return_type": -r :recursive=True: <|object|>',
                    'ovals' :   {
                                # role.get_roles() knows no read_oid.
                                'return_type'   : ['name', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find roles this role is in.'),
                                    '--return-type'         : _('Attribute to return.'),
                                    '-r'                    : _('Find roles recursive.'),
                                },
                },
    'list_hosts'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role list_hosts {role}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List assigned hosts.'),
                                },
                    },

    'list_devices'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role list_devices {role}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List assigned devices.'),
                                },
                    },
    'list_policies'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role list_policies [--return-type <type>] [--policy-types <type1,type2>] {role}'),
                    'cmd'   :   '--return-type :"return_type": --policy-types :[policy_types]: <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                           : _('List assigned policies.'),
                                    '--return-type'                 : 'Attribute to return.',
                                    '--policy-types <type1,type2>'  : _('Policy types to list.'),
                                },
                },
    'list_dynamic_groups'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role list_dynamic_groups {role}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List dynamic groups of role.'),
                                },
                },
    'find_accessgroups'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role find_accessgroups [--return-type <return_type>] {role}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find accessgroups this role is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },
    'find_groups'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role find_groups [--return-type <return_type>] {role}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find groups this role is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },
    'find_clients'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role find_clients [--return-type <return_type>] {role}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find clients this role is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },
    'find_hosts'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role find_hosts [--return-type <return_type>] {role}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find hosts this role is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },
    'find_nodes'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role find_nodes [--return-type <return_type>] {role}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find nodes this role is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },
    'find_vlans'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role find_vlans [--return-type <return_type>] {role}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find VLANs this role is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },

    'find_scopes'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role find_scopes [--return-type <return_type>] {role}'),
                    'cmd'   :   '--return-type :"return_type": [|object|]',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find scopes this role is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },
    'find_shares'   : {
                    '_cmd_usage_help' : _('Usage: otpme-role find_shares [-r] [--return-type <return_type>] {role}'),
                    'cmd'   :   '-r :recursive=True: --return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'path', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                       : _('Find shares this role is assigned to.'),
                                    '-r'                        : _('Also shares of the roles above this role.'),
                                    '--return-type'             : _('Attribute to return.'),
                                },
                },
    }

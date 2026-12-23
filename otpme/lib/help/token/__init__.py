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

from .. import register_cmd_help

def register():
    register_cmd_help(command="token", help_dict=cmd_help)

cmd_help = {
    '_need_command'             : True,
    '_include_global_opts'      : True,
    '_usage_help'               : _("Usage: otpme-token [--type <token_type>] {command} [token]"),
    # The commands of the REST API (restd, see otpme/lib/rest). add is
    # a command of each token type, see their help files. Not test,
    # nothing that shows or sets the secret of a token, no deploy.
    '_rest_commands'            : [
                                    'show', 'list', 'del', 'enable',
                                    'disable', 'rename', 'move', 'touch',
                                    'description', 'device_name', 'info',
                                    'show_info', 'get_config',
                                    'show_config', 'show_oid', 'show_uuid',
                                    'changelog', 'auto_disable',
                                    'auto_delete', 'remove_orphans',
                                    'add_acl', 'del_acl', 'list_acls',
                                    'enable_acl_inheritance',
                                    'disable_acl_inheritance',
                                    'add_policy', 'remove_policy',
                                    'list_policies', 'add_dynamic_group',
                                    'remove_dynamic_group',
                                    'list_dynamic_groups', 'auth_script',
                                    'enable_auth_script',
                                    'disable_auth_script',
                                    'enable_portal_mgmt',
                                    'disable_portal_mgmt', 'enable_offline',
                                    'disable_offline', 'offline_expiry',
                                    'offline_unused_expiry',
                                    'enable_session_keep',
                                    'disable_session_keep', 'find_hosts',
                                    'find_nodes', 'find_groups',
                                    'find_accessgroups', 'find_roles',
                                    'find_scopes', 'find_shares',
                                    'find_clients', 'find_vlans',
                                ],
    # The REST commands that answer with a list in "data" too. show: a
    # dict a row, without an object only.
    '_rest_data'                : [
                                    'show', 'list',
                                    'list_acls', 'list_policies',
                                    'list_dynamic_groups', 'find_hosts',
                                    'find_nodes', 'find_groups',
                                    'find_accessgroups', 'find_roles',
                                    'find_scopes', 'find_shares',
                                    'find_clients', 'find_vlans',
                                ],

    'show'      : {
                    '_cmd_usage_help' : _('Usage: otpme-token show [--policy-limit <limit>] [--role-limit <limit>] [--scope-limit <limit>] [--fields <field1,field2,field3>] [-z <size_limit>] [-a] [--limit <limit>] [token]'),
                    'cmd'   :   '--policy-limit :max_policies: --role-limit :max_roles: --scope-limit :max_scopes: --limit :limit: --fields :"output_fields": -z :max_len: -a :show_all=True: [|object|]',
                    '_help' :   {
                                    'cmd'                   : _('Show token(s).'),
                                    '-a'                    : _('Show all tokens.'),
                                    '-z <limit>'            : _('Limit output size.'),
                                    '--fields f1,f2,f3'     : _('Output only given fields.'),
                                    '--role-limit <limit>'  : _('Output max roles.'),
                                    '--scope-limit <limit>' : _('Output max scopes.'),
                                    '--policy-limit <limit>': _('Output max policies.'),
                                    '--limit <limit>'       : _('Limit number of items shown per object.'),
                                },
                },

    'list'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token list [-a] [pattern]'),
                    'cmd'   :   '-a :show_all=True: ["search_regex"]',
                    '_help' :   {
                                    'cmd'                   : _('List tokens.'),
                                    '-a'                    : _('Show all tokens.'),
                                },
                },

    'add'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token --type <token_type> add {token}'),
                    '_help' :   {
                                    'cmd'                       : _('Add new token.'),
                                },
                },

    'del'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token del [--no-trash] {token}'),
                    'cmd'   :   '--no-trash :add_to_trash=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Delete token.'),
                                    '--no-trash'            : _('Delete without moving the object to the trash.'),
                                },
                },

    'deploy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token deploy --list-token-types'),
                    '_help' :   {
                                    'cmd'                       : _('List deployable token types.'),
                                    '--list-token-types'        : _('List deployable token types.'),
                                },
                },

    'get_config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token get_config {token} {parameter}'),
                    'cmd'   :   '<|object|> <"parameter">',
                    '_help' :   {
                                    'cmd'                   : _('Get config parameter.'),
                                },
                },
    'show_oid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token show_oid [--full] {token}'),
                    'cmd'   :   '--full :full=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the OID of the object.'),
                                    '--full'                : _('Show the full OID.'),
                                },
                },
    'show_uuid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token show_uuid {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the UUID of the object.'),
                                },
                },
    'changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token changelog {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show object changelog.'),
                                },
                },
    'edit_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token edit_changelog {token} {entry_id} {comment}'),
                    'cmd'   :   '<|object|> <entry_id> <"comment">',
                    '_help' :   {
                                    'cmd'                   : _('Edit changelog entry comment.'),
                                },
                },
    'del_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token del_changelog {token} {entry_id}'),
                    'cmd'   :   '<|object|> <entry_id>',
                    '_help' :   {
                                    'cmd'                   : _('Remove changelog entry comment.'),
                                },
                },
    'clear_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token clear_changelog {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Clear object changelog.'),
                                },
                },

    'touch'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token touch {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Touch token (e.g. migrate).'),
                                },
                },

    'dump_token_data'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token dump_token_data {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Dump token authentication data.'),
                                },
                },

    'set_token_data'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token set_token_data {token} {file}'),
                    'cmd'   :   '<|object|> <file:token_data>',
                    '_help' :   {
                                    'cmd'                   : _('Set token authentication data.'),
                                },
                },

    'enable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token enable [--share-notify] [--no-share-notify] [--no-persist-mount] {token}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --no-persist-mount :persist_mount=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable token.'),
                                    '--share-notify'        : _('Send notification to all online hosts on new share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on new share permissions.'),
                                    '--no-persist-mount'    : _('Do not persist new share mount on hosts.'),
                                },
                },

    'disable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token disable [--share-notify] [--no-share-notify] [--no-persist-mount] {token}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --no-persist-mount :persist_mount=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable token.'),
                                    '--share-notify'        : _('Send notification to all online hosts on revoked share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on revoked share permissions.'),
                                    '--no-persist-mount'    : _('Keep persisted share mount on hosts (transient unmount only).'),
                                },
                },

    'auto_disable'          : {
                    '_cmd_usage_help' : _('Usage: otpme-token auto_disable [-u] {token} {time}'),
                    'cmd'   :   '-u :unused=True: <|object|> <auto_disable>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto disable value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                    '-u'                    : _('Disable object if it was unused for the given time.'),
                                },
                },

    'auto_delete'           : {
                    '_cmd_usage_help' : _('Usage: otpme-token auto_delete [-u] {token} {time}'),
                    'cmd'   :   '-u :unused=True: <|object|> <auto_delete>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto delete value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                    '-u'                    : _('Delete object if it was unused for the given time.'),
                                },
                },

    'rename'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token rename {token} {new_name}'),
                    'cmd'   :   '<|object|> <"new_name">',
                    '_help' :   {
                                    'cmd'                   : _('Rename token.'),
                                },
                },


    'move'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token move [-r] [--keep-acls] {src_user/token} {dst_user/token}'),
                    'cmd'   :   '-r :replace=True: --keep-acls :keep_acls=True: <|object|> <"new_token_path">',
                    '_help' :   {
                                    'cmd'                   : _('Move token.'),
                                    '-r'                    : _('Replace destination token and keep its UUID.'),
                                    '--keep-acls'           : _('Keep object ACLs.'),
                                },
                },

    'add_dynamic_group'   : {
                    '_cmd_usage_help' : _('Usage: otpme-token add_dynamic_group {token} {group_name}'),
                    'cmd'   :   '<|object|> <"group_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add dynamic group to token.'),
                                },
                },

    'remove_dynamic_group'   : {
                    '_cmd_usage_help' : _('Usage: otpme-token remove_dynamic_group {token} {group_name}'),
                    'cmd'   :   '<|object|> <"group_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove dynamic group from token.'),
                                },
                },

     'config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token config [-d] [-a] {token} {param} [value]'),
                    'cmd'   :   '-d :delete=True: -a :append=True: <|object|> <"parameter"> [value]',
                    '_help' :   {
                                    'cmd'                   : _('Add config parameter to token.'),
                                    '-a'                    : _('Append value to config parameter.'),
                                    '-d'                    : _('Delete config parameter.'),
                                },
                },

    'show_config'      : {
                    '_cmd_usage_help' : _('Usage: otpme-token show_config {token} [parameter]'),
                    'cmd'   :   '<|object|> ["parameter"]',
                    '_help' :   {
                                    'cmd'                   : _('Show token config parameters.'),
                                },
                },

     #'add_extension'    : {
     #               '_cmd_usage_help' : _('Usage: otpme-token add_extension {token} {extension}'),
     #               'cmd'   :   '<|object|> <extension>',
     #               '_help' :   {
     #                               'cmd'                   : _('Add extension to token.'),
     #                           },
     #           },

     #'remove_extension'    : {
     #               '_cmd_usage_help' : _('Usage: otpme-token remove_extension {token} {extension}'),
     #               'cmd'   :   '<|object|> <extension>',
     #               '_help' :   {
     #                               'cmd'                   : _('Remove extension from token.'),
     #                           },
     #           },

     #'add_attribute'    : {
     #               '_cmd_usage_help' : _('Usage: otpme-token add_attribute {token} {attribute}=[value]'),
     #               'cmd'   :   '<|object|> <attribute>=[value]',
     #               '_help' :   {
     #                               'cmd'                   : _('Add (LDAP) attribute to token.'),
     #                           },
     #           },

     #'del_attribute'    : {
     #               '_cmd_usage_help' : _('Usage: otpme-token del_attribute {token} {attribute}=[value]'),
     #               'cmd'   :   '<|object|> <attribute>=[value]',
     #               '_help' :   {
     #                               'cmd'                   : _('Delete (LDAP) attribute from token.'),
     #                           },
     #           },

     #'add_object_class'    : {
     #               '_cmd_usage_help' : _('Usage: otpme-token add_object_class {token} {object_class}'),
     #               'cmd'   :   '<|object|> <object_class>',
     #               '_help' :   {
     #                               'cmd'                   : _('Add (LDAP) object class to token.'),
     #                           },
     #           },

     #'del_object_class'    : {
     #               '_cmd_usage_help' : _('Usage: otpme-token del_object_class {token} {object_class}'),
     #               'cmd'   :   '<|object|> <object_class>',
     #               '_help' :   {
     #                               'cmd'                   : _('Delete (LDAP) object class from token.'),
     #                           },
     #           },

     #'show_ldif'    : {
     #               '_cmd_usage_help' : 'Usage: otpme-token show_ldif {token}',
     #               'cmd'   :   '<|object|>',
     #               '_help' :   {
     #                               'cmd'                   : 'show ldif representation of token',
     #                           },
     #           },

    'add_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-token add_acl {token} {role|token} {role_path|token_path} {acl[:value][,acl[:value]]}'),
                    'cmd'   :   '<|object|> <"owner_type"> <"owner_name"> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Add ACL to token.'),
                                },
                },

    'del_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-token del_acl {token} {acl[,acl]}'),
                    'cmd'   :   '<|object|> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Delete ACL from token.'),
                                },
                },

    'list_acls'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token list_acls {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List ACLs set on this token.'),
                                },
                },


    'enable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token enable_acl_inheritance {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable ACL inheritance for token.'),
                                },
                },


    'disable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token disable_acl_inheritance {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable ACL inheritance for token.'),
                                },
                },

     'find_acls'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token find_acls {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Find ACLs this token holds on other objects.'),
                                },
                },

    'remove_orphans'   : {
                    '_cmd_usage_help' : _('Usage: otpme-token remove_orphans {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Remove orphan UUIDs.'),
                                },
                },

    'description'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token description {token} [description]'),
                    'cmd'   :   '<|object|> ["description"]',
                    '_help' :   {
                                    'cmd'                   : _('Set token description.'),
                                },
                },

    'device_name'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token device_name {token} [device_name]'),
                    'cmd'   :   '<|object|> ["device_name"]',
                    '_help' :   {
                                    'cmd'                   : _('Set the label of the device this token lives on.'),
                                },
                },

    'info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token info [--purpose <purpose>] [--language <language>] {token} [info]'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|> ["info"]',
                    '_help' :   {
                                    'cmd'                   : _('Set token info'),
                                    '--purpose <purpose>'   : _('Change info for purpose.'),
                                    '--language <lang>'     : _('Change info for language.'),
                                },
                },

    'dump_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token dump_info [--purpose <purpose>] [--language <language>] {token}'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Dump token info'),
                                    '--purpose <purpose>'   : _('Dump info for purpose.'),
                                    '--language <lang>'     : _('Dump info for language.'),
                                },
                },

    'show_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token show_info {token}'),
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
                    '_cmd_usage_help' : _('Usage: otpme-token export [--password <password>] {token}'),
                    'cmd'   :   '--password :"password": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Export token config to stdout.'),
                                    '--password <password>' : _('Encrypt object config with password.'),
                                },
                },

    'add_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token add_policy {token} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add policy to token.'),
                                },
                },

    'remove_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token remove_policy {token} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove policy from token.'),
                                },
                },


    'list_policies'   : {
                    '_cmd_usage_help' : _('Usage: otpme-token list_policies [--return-type <return_type>] [--policy-types <type1,type2>] {token}'),
                    'cmd'   :   '--return-type :"return_type": --policy-types :[policy_types]: <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                           : _('List assigned policies.'),
                                    '--return-type'                 : _('Attribute to return.'),
                                    '--policy-types <type1,type2>'  : _('Policy types to list.'),
                                },
                },

    'find_hosts'   : {
                    '_cmd_usage_help' : _('Usage: otpme-token find_hosts [--return-type <return_type>] {token}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find hosts this token is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },

    'find_nodes'   : {
                    '_cmd_usage_help' : _('Usage: otpme-token find_nodes [--return-type <return_type>] {token}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find nodes this token is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },

    'find_groups'   : {
                    '_cmd_usage_help' : _('Usage: otpme-token find_groups [--return-type <return_type>] [--include-roles] {token}'),
                    'cmd'   :   '--return-type :"return_type": --include-roles :include_roles=True: <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find groups this token is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                    '--include-roles'       : _('Also list groups the token is in via its roles.'),
                                },
                },

    'find_accessgroups'   : {
                    '_cmd_usage_help' : _('Usage: otpme-token find_accessgroups [--return-type <return_type>] [--include-roles] {token}'),
                    'cmd'   :   '--return-type :"return_type": --include-roles :include_roles=True: <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find accessgroups this token is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                    '--include-roles'       : _('Also list accessgroups the token is in via its roles.'),
                                },
                },

    'find_roles'   : {
                    '_cmd_usage_help' : _('Usage: otpme-token find_roles [--return-type <return_type>] [-r] {token}'),
                    'cmd'   :   '--return-type :"return_type": -r :recursive=True: <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find roles this token is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                    '-r'                    : _('List roles recursive.'),
                                },
                },

    'list_dynamic_groups'   : {
                    '_cmd_usage_help' : _('Usage: otpme-token list_dynamic_groups [--include-roles] {token}'),
                    'cmd'   :   '--include-roles :include_roles=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List dynamic groups of token.'),
                                    '--include-roles'       : _('Also list dynamic groups of the tokens roles.'),
                                },
                },

    'find_scopes'   : {
                    '_cmd_usage_help' : _('Usage: otpme-token find_scopes [--return-type <return_type>] [--include-roles] {token}'),
                    'cmd'   :   '--return-type :"return_type": --include-roles :include_roles=True: <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find scopes this token is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                    '--include-roles'       : _('Also list scopes the token is in via its roles.'),
                                },
                },

    'find_shares'   : {
                    '_cmd_usage_help' : _('Usage: otpme-token find_shares [--return-type <return_type>] {token}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'path', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find shares this token is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },

    'find_clients'   : {
                    '_cmd_usage_help' : _('Usage: otpme-token find_clients [--return-type <return_type>] {token}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find clients this token is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },

    'find_vlans'   : {
                    '_cmd_usage_help' : _('Usage: otpme-token find_vlans [--return-type <return_type>] {token}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find VLANs this token is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },

    'enable_auth_script'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token enable_auth_script {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable token authorization script.'),
                                },
                },


    'disable_auth_script'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token disable_auth_script {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable token authorization script.'),
                                },
                },


    'auth_script'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token auth_script {token} {auth_script} [-- script_options]'),
                    'cmd'   :   '<|object|> <"auth_script"> ["script_options"]',
                    '_help' :   {
                                    'cmd'                   : _('Change token authorization script.'),
                                },
                },


    'enable_portal_mgmt'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token enable_portal_mgmt {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Let the user manage the token in the SSO portal.'),
                                },
                },


    'disable_portal_mgmt'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token disable_portal_mgmt {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('The SSO portal may only delete the token.'),
                                },
                },


    'enable_offline'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token enable_offline {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable offline usage (caching) of token.'),
                                },
                },


    'disable_offline'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token disable_offline {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable offline usage (caching) of token.'),
                                },
                },


    'offline_expiry'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token offline_expiry {token}'),
                    'cmd'   :   '<|object|> <"expiry">',
                    '_help' :   {
                                    'cmd'                   : _('Set offline expiry timeout (caching) of token.'),
                                },
                },


    'offline_unused_expiry'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token offline_unused_expiry {token}'),
                    'cmd'   :   '<|object|> <"expiry">',
                    '_help' :   {
                                    'cmd'                   : _('Set offline unused expiry timeout (caching) of token.'),
                                },
                },


    'enable_session_keep'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token enable_session_keep {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable keeping of login session (e.g. on shutdown).'),
                                },
                },


    'disable_session_keep'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token disable_session_keep {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable keeping of login session.'),
                                },
                },


    'test'    : {
                    # No password on the command line: it would end up in
                    # the shell history and in ps, and the test command
                    # takes no arguments anyway (see token.py commands),
                    # so anything given here was dropped before it
                    # reached the method, which then asked for it.
                    '_cmd_usage_help' : _('Usage: otpme-token test {token}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Test if the token verifies an OTP/password (asks for it).'),
                                },
                },

    'temp_password'    : {
                    '_cmd_usage_help' : _('Usage: otpme-token temp_password [--generate] [--duration 1h] [--remove] [--weak-password] {token} [password]'),
                    'cmd'   :   '--generate :auto_password=True: --duration :"duration": --remove :remove=True: --weak-password :weak_password=True: <|object|> ["password"]',
                    '_help' :   {
                                    'cmd'                   : _('Set token temp password.'),
                                    '--duration <1h>'       : _('Temp password validity duration.'),
                                    '--generate'            : _('Generate temp password.'),
                                    '--remove'              : _('Remove temp password.'),
                                    '--weak-password'       : _('Allow a password the password policy rejects (needs force_password ACL).'),
                                },
                },
    }

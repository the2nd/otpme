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
    register_cmd_help(command="client", help_dict=cmd_help)

cmd_help = {
    '_need_command'             : True,
    '_include_global_opts'      : True,
    '_usage_help'               : _("Usage: otpme-client {command} [client]"),

    'show'      : {
                    '_cmd_usage_help' : _('Usage: otpme-client show [--policy-limit <limit>] [--scope-limit <limit>] [--fields <field1,field2,field3>] [-z <size_limit>] [-a] [--limit <limit>] [--sort-by <attribute>] [--reverse] [--raw] [--csv] [--csv-sep <separator>] [client]'),
                    'cmd'   :   '--policy-limit :max_policies: --scope-limit :max_scopes: --limit :limit: --fields :"output_fields": -z :max_len: --sort-by :"sort_by": --reverse :reverse=True: -a :show_all=True: --raw :header=False: --csv :csv=True: --csv-sep :"csv_sep": [|object|]',
                    '_help' :   {
                                    'cmd'                   : _('Show client(s)'),
                                    '-a'                    : _('Show all clients.'),
                                    '-z <limit>'            : _('Limit output size'),
                                    '--fields f1,f2,f3'     : _('Output only given fields'),
                                    '--policy-limit <limit>': _('Output max policies.'),
                                    '--scope-limit <limit>' : _('Output max scopes.'),
                                    '--limit <limit>'       : _('Limit number of items shown per object.'),
                                    '--reverse'             : _('Reverse the output order.'),
                                    '--sort-by <attribute>' : _('Sort output by <attribute>.'),
                                    '--raw'                 : _('Output table without any headers/borders.'),
                                    '--csv'                 : _('Output table as CSV.'),
                                    '--csv-sep <separator>' : _('Separator between the CSV columns.'),
                                },
                },

    'list'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client list [--attribute attribute] [-a] [pattern]'),
                    'cmd'   :   '--attribute :"attribute": -a :show_all=True: ["search_regex"]',
                    '_help' :   {
                                    'cmd'                       : _('List clients'),
                                    '-a'                        : _('List all clients.'),
                                    '--attribute <attribute>'   : _('Match the pattern against this attribute instead of the name.'),
                                },
                },

    'add'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client add [--enable-oidc] [--scopes <scope1,scope2>] [--add-scopes <scope1,scope2>] [--no-default-scopes] {client} [address]'),
                    'cmd'   :   '<|object|> --enable-oidc :enable_oidc=True: --scopes :[scopes]: --add-scopes :[add_scopes]: --no-default-scopes :no_default_scopes=True: ["address"]',
                    '_help' :   {
                                    'cmd'                           : _('Add new client'),
                                    '--enable-oidc'                 : _('Enable OIDC for client.'),
                                    '--scopes <scope1,scope2>'      : _('Use these scopes (replaces site default).'),
                                    '--add-scopes <scope1,scope2>'  : _('Append these scopes on top of resolved set.'),
                                    '--no-default-scopes'           : _('Do not bootstrap from site oidc_default_scopes.'),
                                },
                },

    'del'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client del [--no-trash] {client}'),
                    'cmd'   :   '--no-trash :add_to_trash=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Delete client'),
                                    '--no-trash'            : _('Delete without moving the object to the trash.'),
                                },
                },

    'get_config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client get_config {client} {parameter}'),
                    'cmd'   :   '<|object|> <"parameter">',
                    '_help' :   {
                                    'cmd'                   : _('Get config parameter.'),
                                },
                },
    'show_oid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client show_oid [--full] {client}'),
                    'cmd'   :   '--full :full=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the OID of the object.'),
                                    '--full'                : _('Show the full OID.'),
                                },
                },
    'show_uuid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client show_uuid {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the UUID of the object.'),
                                },
                },
    'changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client changelog {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show object changelog.'),
                                },
                },
    'edit_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client edit_changelog {client} {entry_id} {comment}'),
                    'cmd'   :   '<|object|> <entry_id> <"comment">',
                    '_help' :   {
                                    'cmd'                   : _('Edit changelog entry comment.'),
                                },
                },
    'del_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client del_changelog {client} {entry_id}'),
                    'cmd'   :   '<|object|> <entry_id>',
                    '_help' :   {
                                    'cmd'                   : _('Remove changelog entry comment.'),
                                },
                },
    'clear_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client clear_changelog {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Clear object changelog.'),
                                },
                },

    'touch'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client touch {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Touch client (e.g. migrate).'),
                                },
                },

    'auto_disable'          : {
                    '_cmd_usage_help' : _('Usage: otpme-client auto_disable [-u] {client} {time}'),
                    'cmd'   :   '-u :unused=True: <|object|> <auto_disable>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto disable value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                    '-u'                    : _('Disable object if it was unused for the given time.'),
                                },
                },

    'auto_delete'           : {
                    '_cmd_usage_help' : _('Usage: otpme-client auto_delete [-u] {client} {time}'),
                    'cmd'   :   '-u :unused=True: <|object|> <auto_delete>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto delete value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                    '-u'                    : _('Delete object if it was unused for the given time.'),
                                },
                },

    'enable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client enable {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable client'),
                                },
                },

    'disable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client disable {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable client'),
                                },
                },

    'rename'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client rename {client} {new_name}'),
                    'cmd'   :   '<|object|> <"new_name">',
                    '_help' :   {
                                    'cmd'                   : _('Rename client'),
                                },
                },

     'config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client config [-d] [-a] {client} {param} [value]'),
                    'cmd'   :   '-d :delete=True: -a :append=True: <|object|> <"parameter"> [value]',
                    '_help' :   {
                                    'cmd'                   : _('Add config parameter to client.'),
                                    '-a'                    : _('Append value to config parameter.'),
                                    '-d'                    : _('Delete config parameter.'),
                                },
                },

    'show_config'      : {
                    '_cmd_usage_help' : _('Usage: otpme-client show_config {client} [parameter]'),
                    'cmd'   :   '<|object|> ["parameter"]',
                    '_help' :   {
                                    'cmd'                   : _('Show client config parameters'),
                                },
                },

     # No LDAP commands here. A client is no LDAP object (nothing
     # calls register_ldap_object() for it) and no extension names
     # "client" among its object types, so add_extension could only
     # ever answer "not valid for this object type" and the attribute
     # and object class commands had nothing to work on.

     #'show_ldif'    : {
     #               '_cmd_usage_help' : 'Usage: otpme-client show_ldif {client}',
     #               'cmd'   :   '<|object|>',
     #               '_help' :   {
     #                               'cmd'                   : 'show ldif representation of client',
     #                           },
     #           },

    'add_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client add_acl {client} {role|token} {role_path|token_path} {acl[:value][,acl[:value]]}'),
                    'cmd'   :   '<|object|> <"owner_type"> <"owner_name"> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Add ACL to client'),
                                },
                },

    'del_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client del_acl {client} {acl[,acl]}'),
                    'cmd'   :   '<|object|> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Delete ACL from client'),
                                },
                },

     'list_acls'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client list_acls {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List ACLs set on this client.'),
                                },
                },


     'enable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client enable_acl_inheritance {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable ACL inheritance for client'),
                                },
                },


     'disable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client disable_acl_inheritance {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable ACL inheritance for client'),
                                },
                },


    'move'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client move [--keep-acls] {client} {unit}'),
                    'cmd'   :   '--keep-acls :keep_acls=True: <|object|> <"new_unit">',
                    '_help' :   {
                                    'cmd'                   : _('Change client\'s unit'),
                                    '--keep-acls'           : _('Keep object ACLs.'),
                                },
                },


    'remove_orphans'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client remove_orphans {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Remove orphan UUIDs'),
                                },
                },


    'description'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client description {client} [description]'),
                    'cmd'   :   '<|object|> ["description"]',
                    '_help' :   {
                                    'cmd'                   : _('Set client description'),
                                },
                },

    'info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client info [--purpose <purpose>] [--language <language>] {client} [info]'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|> ["info"]',
                    '_help' :   {
                                    'cmd'                   : _('Set client info'),
                                    '--purpose <purpose>'   : _('Change info for purpose.'),
                                    '--language <lang>'     : _('Change info for language.'),
                                },
                },

    'dump_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client dump_info [--purpose <purpose>] [--language <language>] {client}'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Dump client info'),
                                    '--purpose <purpose>'   : _('Dump info for purpose.'),
                                    '--language <lang>'     : _('Dump info for language.'),
                                },
                },

    'show_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client show_info {client}'),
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
                    '_cmd_usage_help' : _('Usage: otpme-client export [--password <password>] {client}'),
                    'cmd'   :   '--password :"password": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Export client config to stdout'),
                                    '--password <password>' : _('Encrypt object config with password.'),
                                },
                },

    'add_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client add_policy {client} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add policy to client'),
                                },
                },

    'remove_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client remove_policy {client} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove policy from client'),
                                },
                },

    'list_tokens'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client list_tokens [--return-type <type>] [--token-types <hotp,totp>] {client}'),
                    'cmd'   :   '--return-type :"return_type": --token-types :[token_types]: [|object|]',
                    '_help' :   {
                                    'cmd'                       : _('List assigned tokens.'),
                                    '--return-type'             : _('Attribute to return.'),
                                    '--token-types <hotp,totp>' : _('Token types to list.'),
                                },
                },
    'list_roles'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client list_roles {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List assigned roles.'),
                                },
                },
    'find_scopes'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client find_scopes [--return-type <return_type>] {client}'),
                    'cmd'   :   '--return-type :"return_type": [|object|]',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find scopes this client is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },
    'find_passwords'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client find_passwords [--return-type <return_type>] {client}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find password objects of this client.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },
    'show_password'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client show_password {client} [entry]'),
                    'cmd'   :   '<|object|> ["entry_name"]',
                    '_help' :   {
                                    'cmd'                   : _('Show the passwords of this client, see otpme-pass.'),
                                },
                },
    'list_policies'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client list_policies [--return-type <type>] [--policy-types <type1,type2>] {client}'),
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

    'add_role'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client add_role [--auto-remove <time>] {client} {role}'),
                    'cmd'   :   '--auto-remove :"auto_remove": <|object|> <"role_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add role to client.'),
                                    '--auto-remove <time>'  : _('Remove the role again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_role'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client remove_role {client} {role}'),
                    'cmd'   :   '<|object|> <"role_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove role from client.'),
                                },
                },

    'list_auto_remove'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client list_auto_remove {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List the members that are removed at a set time.'),
                                },
                },

    'add_token'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client add_token [--skip-portal-token] [--auto-remove <time>] {client} {token} [token_options]'),
                    'cmd'   :   '--skip-portal-token :skip_portal_token=True: --auto-remove :"auto_remove": <|object|> <"token_path"> ["token_options"]',
                    '_help' :   {
                                    'cmd'                   : _('Add token to client.'),
                                    '--skip-portal-token'   : _('Do not add the tokens the SSO portal manages along with an SSO token.'),
                                    '--auto-remove <time>'  : _('Remove the token again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_token'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client remove_token [--skip-portal-token] {client} {token}'),
                    'cmd'   :   '--skip-portal-token :skip_portal_token=True: <|object|> <"token_path">',
                    '_help' :   {
                                    'cmd'                   : _('Remove token from client.'),
                                    '--skip-portal-token'   : _('Do not remove the tokens the SSO portal manages along with an SSO token.'),
                                },
                },

    'limit_logins'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client limit_logins {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Limit logins.'),
                                },
                },

    'unlimit_logins'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client unlimit_logins {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Unlimit logins.'),
                                },
                },

    'secret'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client secret {client} [secret]'),
                    'cmd'   :   '<|object|> ["secret"]',
                    '_help' :   {
                                    'cmd'                   : _('Change client\'s secret'),
                                },
                },


    'show_secret'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client show_secret {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show client\'s secret'),
                                },
                },

    'enable_dot1x'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client enable_dot1x {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable dot1x auth for this client.'),
                                },
                },

    'disable_dot1x'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client disable_dot1x {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable dot1x auth for this client.'),
                                },
                },

    'enable_oidc'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client enable_oidc {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable OIDC auth for this client.'),
                                },
                },

    'disable_oidc'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client disable_oidc {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable OIDC auth for this client.'),
                                },
                },

    'enable_auth_cache'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client enable_auth_cache {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable auth cache for this client.'),
                                },
                },

    'disable_auth_cache'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client disable_auth_cache {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable auth cache for this client.'),
                                },
                },

    'auth_cache_timeout'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client auth_cache_timeout {client} {timeout}'),
                    'cmd'   :   '<|object|> <timeout>',
                    '_help' :   {
                                    'cmd'                   : _('Set auth cache timeout for this client.'),
                                },
                },

    'enable_sso'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client enable_sso {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable SSO app for this client.'),
                                },
                },

    'disable_sso'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client disable_sso {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable SSO app for this client.'),
                                },
                },

    'sso_name'      : {
                    '_cmd_usage_help' : _('Usage: otpme-client sso_name {client} {sso_name}'),
                    'cmd'   :   '<|object|> <"sso_name">',
                    '_help' :   {
                                    'cmd'                   : _('Change client\'s SSO name.'),
                                },
                },

    'sso_logo'      : {
                    '_cmd_usage_help' : _('Usage: otpme-client sso_logo {client} {image_path}'),
                    'cmd'   :   '<|object|> <file:image_data>',
                    '_help' :   {
                                    'cmd'                   : _('Add SSO logo.'),
                                },
                },

    'dump_sso_logo'      : {
                    '_cmd_usage_help' : _('Usage: otpme-client dump_sso_logo {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Dump SSO logo as base64.'),
                                },
                },

    'del_sso_logo'      : {
                    '_cmd_usage_help' : _('Usage: otpme-client del_sso_logo {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Delete SSO logo.'),
                                },
                },

    'login_url'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client login_url {client} {login_url}'),
                    'cmd'   :   '<|object|> <"login_url">',
                    '_help' :   {
                                    'cmd'                   : _('Change client\'s login URL.'),
                                },
                },

    'helper_url'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client helper_url {client} {helper_url}'),
                    'cmd'   :   '<|object|> <"helper_url">',
                    '_help' :   {
                                    'cmd'                   : _('Change client\'s SSO helper URL.'),
                                },
                },

    'enable_sso_popup'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client enable_sso_popup {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable SSO popup for this client.'),
                                },
                },

    'disable_sso_popup'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client disable_sso_popup {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable SSO popup app for this client.'),
                                },
                },

    'add_address'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client add_address {client} {address}'),
                    'cmd'   :   '<|object|> <"address">',
                    '_help' :   {
                                    'cmd'                   : _('Add address to client'),
                                },
                },

    'del_address'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client del_address {client} {address}'),
                    'cmd'   :   '<|object|> <"address">',
                    '_help' :   {
                                    'cmd'                   : _('Delete address from client'),
                                },
                },

    'add_oidc_redirect_uri'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client add_oidc_redirect_uri {client} {uri}'),
                    'cmd'   :   '<|object|> <"uri">',
                    '_help' :   {
                                    'cmd'                   : _('Add OIDC redirect URI to client.'),
                                },
                },

    'del_oidc_redirect_uri'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client del_oidc_redirect_uri {client} {uri}'),
                    'cmd'   :   '<|object|> <"uri">',
                    '_help' :   {
                                    'cmd'                   : _('Remove OIDC redirect URI from client.'),
                                },
                },

    'show_oidc_redirect_uris'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client show_oidc_redirect_uris {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List OIDC redirect URIs of client.'),
                                },
                },

    'add_oidc_logout_redirect_uri'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client add_oidc_logout_redirect_uri {client} {uri}'),
                    'cmd'   :   '<|object|> <"uri">',
                    '_help' :   {
                                    'cmd'                   : _('Add OIDC post-logout redirect URI to client.'),
                                },
                },

    'del_oidc_logout_redirect_uri'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client del_oidc_logout_redirect_uri {client} {uri}'),
                    'cmd'   :   '<|object|> <"uri">',
                    '_help' :   {
                                    'cmd'                   : _('Remove OIDC post-logout redirect URI from client.'),
                                },
                },

    'show_oidc_logout_redirect_uris'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client show_oidc_logout_redirect_uris {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List OIDC post-logout redirect URIs of client.'),
                                },
                },

    'oidc_auth_method'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client oidc_auth_method {client} {method}'),
                    'cmd'   :   '<|object|> <"method">',
                    '_help' :   {
                                    'cmd'                   : _('Set OIDC token endpoint auth method (client_secret_basic, client_secret_post, none).'),
                                },
                },

    'oidc_id_token_alg'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client oidc_id_token_alg {client} {alg}'),
                    'cmd'   :   '<|object|> <"alg">',
                    '_help' :   {
                                    'cmd'                   : _('Set OIDC ID token signing alg (RS256, RS384, RS512, ES256, ES384, ES512, EdDSA).'),
                                },
                },

    'oidc_subject_type'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client oidc_subject_type {client} {subject_type}'),
                    'cmd'   :   '<|object|> <"subject_type">',
                    '_help' :   {
                                    'cmd'                   : _('Set OIDC subject type (public or pairwise).'),
                                },
                },

    'oidc_sector_identifier_uri'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client oidc_sector_identifier_uri [--no-validate] [--clear] {client} [uri]'),
                    'cmd'   :   '--no-validate :no_validate=True: --clear :clear=True: <|object|> ["uri"]',
                    '_help' :   {
                                    'cmd'                   : _('Set or clear the OIDC sector identifier URI (only relevant for pairwise subjects). The URI is fetched and must list all redirect URIs of the client.'),
                                    '--no-validate'         : _('Do not fetch the URI, also not when a redirect URI is added. Needs edit:unchecked_oidc_sector_identifier_uri.'),
                                    '--clear'               : _('Remove the sector identifier URI.'),
                                },
                },

    'oidc_backchannel_logout_uri'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client oidc_backchannel_logout_uri [--clear] {client} [uri]'),
                    'cmd'   :   '--clear :clear=True: <|object|> ["uri"]',
                    '_help' :   {
                                    'cmd'                   : _('Set or clear the OIDC backchannel logout URI (server-to-server logout notification).'),
                                    '--clear'               : _('Remove the backchannel logout URI.'),
                                },
                },

    'enable_oidc_force_backchannel_logout'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client enable_oidc_force_backchannel_logout {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Force back-channel logout POSTs to the RP.'),
                                },
                },

    'disable_oidc_force_backchannel_logout'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client disable_oidc_force_backchannel_logout {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable forced back-channel logout.'),
                                },
                },

    'enable_oidc_backchannel_tls_verify'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client enable_oidc_backchannel_tls_verify {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable TLS certificate verification for back-channel logout POSTs to the RP.'),
                                },
                },

    'disable_oidc_backchannel_tls_verify'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client disable_oidc_backchannel_tls_verify {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable TLS certificate verification for back-channel logout. Use only for lab/dev RPs with self-signed certs; in production pin a CA via oidc_backchannel_ca_cert instead.'),
                                },
                },

    'oidc_backchannel_ca_cert'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client oidc_backchannel_ca_cert [--clear] {client} {ca_cert_file}'),
                    'cmd'   :   '--clear :clear=True: <|object|> [file:ca_cert]',
                    '_help' :   {
                                    'cmd'                   : _('Pin a PEM CA bundle (read from file) used to verify the RP TLS cert on back-channel logout (replaces the system trust store for this client).'),
                                    '--clear'               : _('Remove the pinned CA bundle (falls back to system trust store).'),
                                },
                },

    'add_oidc_grant_type'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client add_oidc_grant_type {client} {grant_type}'),
                    'cmd'   :   '<|object|> <"grant_type">',
                    '_help' :   {
                                    'cmd'                   : _('Allow OIDC grant type (authorization_code, refresh_token, client_credentials, urn:ietf:params:oauth:grant-type:device_code).'),
                                },
                },

    'del_oidc_grant_type'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client del_oidc_grant_type {client} {grant_type}'),
                    'cmd'   :   '<|object|> <"grant_type">',
                    '_help' :   {
                                    'cmd'                   : _('Disable OIDC grant type for client.'),
                                },
                },

    'show_oidc_grant_types'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client show_oidc_grant_types {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List allowed OIDC grant types of client.'),
                                },
                },

    'add_oidc_response_type'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client add_oidc_response_type {client} {response_type}'),
                    'cmd'   :   '<|object|> <"response_type">',
                    '_help' :   {
                                    'cmd'                   : _('Allow OIDC response type (code, "code id_token").'),
                                },
                },

    'del_oidc_response_type'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client del_oidc_response_type {client} {response_type}'),
                    'cmd'   :   '<|object|> <"response_type">',
                    '_help' :   {
                                    'cmd'                   : _('Disable OIDC response type for client.'),
                                },
                },

    'show_oidc_response_types'   : {
                    '_cmd_usage_help' : _('Usage: otpme-client show_oidc_response_types {client}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List allowed OIDC response types of client.'),
                                },
                },

    'access_group'    : {
                    '_cmd_usage_help' : _('Usage: otpme-client access_group {client} [access_group]'),
                    'cmd'   :   '<|object|> ["access_group"]',
                    '_help' :   {
                                    'cmd'                   : _('Change client\'s accessgroup'),
                                },
                },
    }

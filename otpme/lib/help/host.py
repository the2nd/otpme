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
    register_cmd_help(command="host", help_dict=cmd_help)

cmd_help = {
    '_need_command'             : True,
    '_include_global_opts'      : True,
    '_usage_help'               : _("Usage: otpme-host {command} [host]"),
    # The commands of the REST API (restd, see otpme/lib/rest). Not
    # renew_cert, public_key or show_password.
    '_rest_commands'            : [
                                    'show', 'list', 'add', 'del', 'enable',
                                    'disable', 'move', 'touch',
                                    'description', 'info', 'show_info',
                                    'config', 'get_config', 'show_config',
                                    'show_oid', 'show_uuid', 'changelog',
                                    'auto_disable', 'auto_delete',
                                    'remove_orphans', 'add_acl', 'del_acl',
                                    'add_policy', 'remove_policy',
                                    'list_policies', 'mac', 'add_role',
                                    'remove_role', 'add_token',
                                    'remove_token', 'add_dynamic_group',
                                    'remove_dynamic_group', 'add_sync_user',
                                    'remove_sync_user', 'add_sync_group',
                                    'remove_sync_group', 'add_sync_role',
                                    'remove_sync_role', 'enable_sync_users',
                                    'disable_sync_users',
                                    'enable_sync_by_login_token',
                                    'disable_sync_by_login_token',
                                    'limit_logins', 'unlimit_logins',
                                    'enable_jotp', 'disable_jotp',
                                    'enable_lotp', 'disable_lotp',
                                    'enable_jotp_rejoin',
                                    'disable_jotp_rejoin', 'gen_jotp',
                                    'list_auto_remove', 'list_users',
                                    'list_tokens', 'list_roles',
                                    'list_dynamic_groups',
                                    'list_sync_users', 'list_sync_groups',
                                    'list_sync_roles', 'find_roles',
                                    'find_groups', 'find_accessgroups',
                                    'find_shares', 'find_passwords',
                                    'dump_cert', 'dump_ca_chain',
                                    'get_public_key',
                                    'get_ssh_authorized_keys',
                                ],
    # The REST commands that answer with a list in "data" too. show: a
    # dict a row, without an object only (with one it is the config).
    '_rest_data'                : [
                                    'show', 'list',
                                    'list_policies', 'list_users',
                                    'list_tokens', 'list_roles',
                                    'list_sync_users', 'list_sync_groups',
                                    'list_sync_roles', 'find_roles',
                                    'find_groups', 'find_accessgroups',
                                    'find_shares', 'find_passwords',
                                ],

    'show'      : {
                    '_cmd_usage_help' : _('Usage: otpme-host show [--policy-limit <limit>] [--token-limit <limit>] [--role-limit <limit>] [--fields <field1,field2,field3>] [-z <size_limit>] [-t] [-a] [--limit <limit>] [--sort-by <attribute>] [--reverse] [--raw] [--csv] [--csv-sep <separator>] [host]'),
                    'cmd'   :   '--policy-limit :max_policies: --token-limit :max_tokens: --role-limit :max_roles: --limit :limit: --fields :"output_fields": -z :max_len: --sort-by :"sort_by": --reverse :reverse=True: -a :show_all=True: -t :show_templates=True: --raw :header=False: --csv :csv=True: --csv-sep :"csv_sep": [|object|]',
                    '_help' :   {
                                    'cmd'                   : _('Show host(s)'),
                                    '-a'                    : _('Show all hosts.'),
                                    '-t'                    : _('Show host templates.'),
                                    '-z <limit>'            : _('Limit output size'),
                                    '--fields f1,f2,f3'     : _('Output only given fields'),
                                    '--policy-limit <limit>': _('Output max policies.'),
                                    '--token-limit <limit>' : _('Output <limit> tokens.'),
                                    '--role-limit <limit>'  : _('Output max roles.'),
                                    '--limit <limit>'       : _('Limit number of items shown per object.'),
                                    '--reverse'             : _('Reverse the output order.'),
                                    '--sort-by <attribute>' : _('Sort output by <attribute>.'),
                                    '--raw'                 : _('Output table without any headers/borders.'),
                                    '--csv'                 : _('Output table as CSV.'),
                                    '--csv-sep <separator>' : _('Separator between the CSV columns.'),
                                },
                },

    'list'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host list [--attribute attribute] [-a] [-t] [pattern]'),
                    'cmd'   :   '--attribute :"attribute": -a :show_all=True: -t :show_templates=True: ["search_regex"]',
                    '_help' :   {
                                    'cmd'                       : _('List hosts.'),
                                    '-a'                        : _('List all hosts.'),
                                    '-t'                        : _('List the host templates instead of the hosts.'),
                                    '--attribute <attribute>'   : _('Match the pattern against this attribute instead of the name.')
                                },
                },

    'add'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host add [--template <template_name>] [--no-template] {host}'),
                    'cmd'   :   '--template :"template_name": --no-template :no_template=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Add new host'),
                                    '--template'            : _('Add host from template.'),
                                    '--no-template'         : _('Do not use the template the unit sets (objecttemplates policy).'),
                                },
                },

    'del'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host del [--no-trash] {host}'),
                    'cmd'   :   '--no-trash :add_to_trash=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Delete host'),
                                    '--no-trash'            : _('Delete without moving the object to the trash.'),
                                },
                },

    'get_config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host get_config {host} {parameter}'),
                    'cmd'   :   '<|object|> <"parameter">',
                    '_help' :   {
                                    'cmd'                   : _('Get config parameter.'),
                                },
                },
    'show_oid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host show_oid [--full] {host}'),
                    'cmd'   :   '--full :full=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the OID of the object.'),
                                    '--full'                : _('Show the full OID.'),
                                },
                },
    'show_uuid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host show_uuid {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the UUID of the object.'),
                                },
                },
    'changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host changelog {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show object changelog.'),
                                },
                },
    'edit_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host edit_changelog {host} {entry_id} {comment}'),
                    'cmd'   :   '<|object|> <entry_id> <"comment">',
                    '_help' :   {
                                    'cmd'                   : _('Edit changelog entry comment.'),
                                },
                },
    'del_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host del_changelog {host} {entry_id}'),
                    'cmd'   :   '<|object|> <entry_id>',
                    '_help' :   {
                                    'cmd'                   : _('Remove changelog entry comment.'),
                                },
                },
    'clear_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host clear_changelog {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Clear object changelog.'),
                                },
                },

    'touch'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host touch {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Touch host (e.g. migrate).'),
                                },
                },

    'enable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host enable {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable host'),
                                },
                },

    'disable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host disable {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable host'),
                                },
                },

    'auto_disable'          : {
                    '_cmd_usage_help' : _('Usage: otpme-host auto_disable [-u] {host} {time}'),
                    'cmd'   :   '-u :unused=True: <|object|> <auto_disable>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto disable value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                    '-u'                    : _('Disable object if it was unused for the given time.'),
                                },
                },

    'auto_delete'           : {
                    '_cmd_usage_help' : _('Usage: otpme-host auto_delete [-u] {host} {time}'),
                    'cmd'   :   '-u :unused=True: <|object|> <auto_delete>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto delete value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                    '-u'                    : _('Delete object if it was unused for the given time.'),
                                },
                },

    'mac'       : {
                    '_cmd_usage_help' : _('Usage: otpme-host mac {host} {mac_address}'),
                    'cmd'   :   '<|object|> <"mac_address">',
                    '_help' :   {
                                    'cmd'                   : _('Set hosts MAC address.'),
                                },
                },

    'config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host config [-d] [-a] {host} {param} [value]'),
                    'cmd'   :   '-d :delete=True: -a :append=True: <|object|> <"parameter"> [value]',
                    '_help' :   {
                                    'cmd'                   : _('Add config parameter to host.'),
                                    '-a'                    : _('Append value to config parameter.'),
                                    '-d'                    : _('Delete config parameter.'),
                                },
                },

    'show_config'      : {
                    '_cmd_usage_help' : _('Usage: otpme-host show_config {host} [parameter]'),
                    'cmd'   :   '<|object|> ["parameter"]',
                    '_help' :   {
                                    'cmd'                   : _('Show host config parameters'),
                                },
                },

     #'add_extension'    : {
     #               '_cmd_usage_help' : _('Usage: otpme-host add_extension {host} {extension}'),
     #               'cmd'   :   '<|object|> <extension>',
     #               '_help' :   {
     #                               'cmd'                   : _('Add extension to host'),
     #                           },
     #           },

     #'remove_extension'    : {
     #               '_cmd_usage_help' : _('Usage: otpme-host remove_extension {host} {extension}'),
     #               'cmd'   :   '<|object|> <extension>',
     #               '_help' :   {
     #                               'cmd'                   : _('Remove extension from host'),
     #                           },
     #           },

     #'add_attribute'    : {
     #               '_cmd_usage_help' : _('Usage: otpme-host add_attribute {host} {attribute}=[value]'),
     #               'cmd'   :   '<|object|> <attribute>=[value]',
     #               '_help' :   {
     #                               'cmd'                   : _('Add (LDAP) attribute to host'),
     #                           },
     #           },

     #'del_attribute'    : {
     #               '_cmd_usage_help' : _('Usage: otpme-host del_attribute {host} {attribute}=[value]'),
     #               'cmd'   :   '<|object|> <attribute>=[value]',
     #               '_help' :   {
     #                               'cmd'                   : _('Delete (LDAP) attribute from host'),
     #                           },
     #           },

     #'add_object_class'    : {
     #               '_cmd_usage_help' : _('Usage: otpme-host add_object_class {host} {object_class}'),
     #               'cmd'   :   '<|object|> <object_class>',
     #               '_help' :   {
     #                               'cmd'                   : _('Add (LDAP) object class to host'),
     #                           },
     #           },

     #'del_object_class'    : {
     #               '_cmd_usage_help' : _('Usage: otpme-host del_object_class {host} {object_class}'),
     #               'cmd'   :   '<|object|> <object_class>',
     #               '_help' :   {
     #                               'cmd'                   : _('Delete (LDAP) object class from host'),
     #                           },
     #           },

     #'show_ldif'    : {
     #               '_cmd_usage_help' : 'Usage: otpme-host show_ldif {host} -a attribute1,attribute2',
     #               'cmd'   :   '<|object|> -a :[attributes]:',
     #               '_help' :   {
     #                               'cmd'                   : 'show ldif representation of host',
     #                               '-a'                    : 'show only given LDIF attributes',
     #                           },
     #           },

    'add_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host add_acl {host} {role|token} {role_path|token_path} {acl[:value][,acl[:value]]}'),
                    'cmd'   :   '<|object|> <"owner_type"> <"owner_name"> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Add ACL to host'),
                                },
                },

    'del_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host del_acl {host} {acl[,acl]}'),
                    'cmd'   :   '<|object|> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Delete ACL from host'),
                                },
                },

     'list_acls'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host list_acls {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List ACLs set on this host.'),
                                },
                },


     'enable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host enable_acl_inheritance {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable ACL inheritance for host'),
                                },
                },


     'disable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host disable_acl_inheritance {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable ACL inheritance for host'),
                                },
                },


    'move'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host move [--keep-acls] {host} {unit}'),
                    'cmd'   :   '--keep-acls :keep_acls=True: <|object|> <"new_unit">',
                    '_help' :   {
                                    'cmd'                   : _('Change host\'s unit'),
                                    '--keep-acls'           : _('Keep object ACLs.')
                                },
                },


    'remove_orphans'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host remove_orphans {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Remove orphan UUIDs'),
                                },
                },


    'description'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host description {host} [description]'),
                    'cmd'   :   '<|object|> ["description"]',
                    '_help' :   {
                                    'cmd'                   : _('Set host description'),
                                },
                },

    'info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host info [--purpose <purpose>] [--language <language>] {host} [info]'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|> ["info"]',
                    '_help' :   {
                                    'cmd'                   : _('Set host info'),
                                    '--purpose <purpose>'   : _('Change info for purpose.'),
                                    '--language <lang>'     : _('Change info for language.'),
                                },
                },

    'dump_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host dump_info [--purpose <purpose>] [--language <language>] {host}'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Dump host info'),
                                    '--purpose <purpose>'   : _('Dump info for purpose.'),
                                    '--language <lang>'     : _('Dump info for language.'),
                                },
                },

    'show_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host show_info {host}'),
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
                    '_cmd_usage_help' : _('Usage: otpme-host export [--password <password>] {host}'),
                    'cmd'   :   '--password :"password": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Export host config to stdout'),
                                    '--password <password>' : _('Encrypt object config with password.'),
                                },
                },

    'add_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host add_policy {host} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add policy to host'),
                                },
                },

    'remove_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host remove_policy {host} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove policy from host'),
                                },
                },

    'list_policies'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host list_policies [--return-type <type>] [--policy-types <type1,type2>] {host}'),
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
    'list_users'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host list_users [--return-type <type>] {host}'),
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
                    '_cmd_usage_help' : _('Usage: otpme-host list_tokens [--return-type <type>] [--token-types <hotp,totp>] {host}'),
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
                    '_cmd_usage_help' : _('Usage: otpme-host list_roles {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List assigned roles.'),
                                },
                },
    'find_roles'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host find_roles [--return-type <return_type>] {host}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find roles this host is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },
    'find_groups'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host find_groups [--return-type <return_type>] {host}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find groups this host is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },
    'find_accessgroups'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host find_accessgroups [--return-type <return_type>] {host}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find accessgroups this host is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },
    'find_shares'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host find_shares [--return-type <return_type>] {host}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find shares this host is assigned to.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },
    'find_passwords'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host find_passwords [--return-type <return_type>] {host}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                   : _('Find password objects of this host.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },
    'show_password'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host show_password {host} [entry]'),
                    'cmd'   :   '<|object|> ["entry_name"]',
                    '_help' :   {
                                    'cmd'                   : _('Show the passwords of this host, see otpme-pass.'),
                                },
                },
    'list_dynamic_groups'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host list_dynamic_groups {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List dynamic groups of host.'),
                                },
                },
    'list_sync_users'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host list_sync_users [--return-type <type>] {host}'),
                    'cmd'   :   '--return-type :"return_type": [|object|]',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                       : _('List sync users.'),
                                    '--return-type'             : _('Attribute to return.'),
                                },
                },

    'list_sync_groups'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host list_sync_groups [--return-type <type>] {host}'),
                    'cmd'   :   '--return-type :"return_type": [|object|]',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                       : _('List sync groups.'),
                                    '--return-type'             : _('Attribute to return.'),
                                },
                },

    'list_sync_roles'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host list_sync_roles [--return-type <type>] {host}'),
                    'cmd'   :   '--return-type :"return_type": [|object|]',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                       : _('List sync roles.'),
                                    '--return-type'             : _('Attribute to return.'),
                                },
                },

    'dump_cert'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host dump_cert {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Dump host cert to stdout'),
                                },
                },


    'dump_ca_chain'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host dump_ca_chain {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Dump host certificate chain of host cert to stdout'),
                                },
                },

    'renew_cert'   : {
                    # This command is not intended to be used by the user
                    # directly. It is called internally when running
                    # otpme-tool renew_cert, which makes the certificate
                    # request on the host itself. Without a request there
                    # is nothing to sign, so it carries no help text and
                    # is not offered.
                    'internal'  : True,
                    'cmd'   :   '<|object|>',
                },

    'public_key'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host public_key {host} [public_key]'),
                    'cmd'   :   '<|object|> ["public_key"]',
                    '_help' :   {
                                    'cmd'                   : _('Change host\'s public key.'),
                                },
                },

    'get_public_key'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host get_public_key {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show host\'s public key.'),
                                },
                },

    'enable_jotp'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host enable_jotp {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable realm join via JOTP.'),
                                },
                },

    'disable_jotp'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host disable_jotp {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable realm join via JOTP.'),
                                },
                },

    'enable_lotp'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host enable_lotp {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable realm leaving via LOTP.'),
                                },
                },

    'disable_lotp'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host disable_lotp {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable realm leaving via LOTP.'),
                                },
                },

    'enable_jotp_rejoin'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host enable_jotp_rejoin {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable printing of rejoin JOTP on realm leave.'),
                                },
                },

    'disable_jotp_rejoin'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host disable_jotp_rejoin {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable printing of rejoin JOTP on realm leave.'),
                                },
                },

    'gen_jotp'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host gen_jotp {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Generate a new JOTP, the old one stops working.'),
                                },
                },

    'add_role'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host add_role [--auto-remove <time>] {host} {role}'),
                    'cmd'   :   '--auto-remove :"auto_remove": <|object|> <"role_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add role to host.'),
                                    '--auto-remove <time>'  : _('Remove the role again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_role'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host remove_role {host} {role}'),
                    'cmd'   :   '<|object|> <"role_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove role from host.'),
                                },
                },

    'list_auto_remove'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host list_auto_remove {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List the members that are removed at a set time.'),
                                },
                },

    'add_token'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host add_token [-i tty,gui,ssh] [--no-auto-sign] [--sign --tags {tag1,tag2,...}] [--auto-remove <time>] {host} {token} [token_options]'),
                    'cmd'   :   '-i :[login_interfaces]: --no-auto-sign :auto_sign=False: --sign :sign=True: --tags :[tags]: --auto-remove :"auto_remove": <|object|> <"token_path"> ["token_options"]',
                    '_help' :   {
                                    'cmd'                   : _('Add token to host.'),
                                    '-i <tty,gui,ssh>'      : _('Limit login to given interface(s).'),
                                    '--sign'                : _('Sign the object with default tags.'),
                                    '--no-auto-sign'        : _('Disable auto sign.'),
                                    '--tags <tag1,tag2>'    : _('Add tags to signature.'),
                                    '--auto-remove <time>'  : _('Remove the token again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_token'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host remove_token [--keep-sign] {host} {token}'),
                    'cmd'   :   '--keep-sign :keep_sign=True: <|object|> <"token_path">',
                    '_help' :   {
                                    'cmd'                   : _('Remove token from host.'),
                                    '--keep-sign'           : _('Do not remove any signature.'),
                                },
                },

    'add_dynamic_group'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host add_dynamic_group {host} {group_name}'),
                    'cmd'   :   '<|object|> <"group_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add dynamic group to host.'),
                                },
                },

    'remove_dynamic_group'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host remove_dynamic_group {host} {group_name}'),
                    'cmd'   :   '<|object|> <"group_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove dynamic group from host.'),
                                },
                },

    'add_sync_user'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host add_sync_user {host} {user}'),
                    'cmd'   :   '<|object|> <"user_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add sync user to host.'),
                                },
                },

    'remove_sync_user'   : {
                    '_cmd_usage_help' : _('Usage: otpme-host remove_sync_user {host} {user}'),
                    'cmd'   :   '<|object|> <"user_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove sync user from host.'),
                                },
                },

    'add_sync_group'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host add_sync_group {host} {group}'),
                    'cmd'   :   '<|object|> <"group_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add sync group.'),
                                },
                },

    'remove_sync_group'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host remove_sync_group {host} {group}'),
                    'cmd'   :   '<|object|> <"group_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove sync group.'),
                                },
                },

    'add_sync_role'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host add_sync_role {host} {[site/]role}'),
                    'cmd'   :   '<|object|> <"role_name">',
                    '_help' :   {
                                    'cmd'                   : _('Sync the users of this role to the host, without allowing them to log in.'),
                                },
                },

    'remove_sync_role'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host remove_sync_role {host} {[site/]role}'),
                    'cmd'   :   '<|object|> <"role_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove sync role.'),
                                },
                },

    'enable_sync_users'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host enable_sync_users {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Sync the sync users, without their tokens.'),
                                },
                },

    'disable_sync_users'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host disable_sync_users {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Stop syncing the sync users.'),
                                },
                },

    'enable_sync_by_login_token'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host enable_sync_by_login_token {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Sync only users that can log in: assigned ones with limited logins, those of the REALM accessgroup otherwise.'),
                                },
                },

    'disable_sync_by_login_token'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host disable_sync_by_login_token {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Sync all users and tokens of the site.'),
                                },
                },

    'limit_logins'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host limit_logins {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Limit logins.'),
                                },
                },

    'unlimit_logins'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host unlimit_logins {host}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Unlimit logins.'),
                                },
                },

    'get_ssh_authorized_keys'    : {
                    '_cmd_usage_help' : _('Usage: otpme-host get_ssh_authorized_keys {host} [user]'),
                    'cmd'   :   '<|object|> ["user"]',
                    '_help' :   {
                                    'cmd'                   : _('Get SSH authorized keys for host.'),
                                },
                },
    }

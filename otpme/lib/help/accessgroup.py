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
    register_cmd_help(command="accessgroup", help_dict=cmd_help)

cmd_help = {
    '_need_command'             : True,
    '_include_global_opts'      : True,
    '_usage_help'               : _("Usage: otpme-accessgroup {command} [accessgroup]"),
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
                                    'add_role', 'remove_role', 'add_token',
                                    'remove_token', 'add_host',
                                    'remove_host', 'add_device',
                                    'remove_device', 'add_child_group',
                                    'remove_child_group',
                                    'add_child_session',
                                    'remove_child_session',
                                    'enable_sessions', 'disable_sessions',
                                    'enable_sotp_signing',
                                    'disable_sotp_signing',
                                    'enable_force_sotp_signing',
                                    'disable_force_sotp_signing',
                                    'enable_timeout_pass_on',
                                    'disable_timeout_pass_on',
                                    'list_auto_remove', 'list_tokens',
                                    'list_roles', 'list_hosts',
                                    'list_devices',
                                ],
    # The REST commands that answer with a list in "data" too. show: a
    # dict a row, without an object only (with one it is the config).
    '_rest_data'                : [
                                    'show', 'list',
                                    'list_policies', 'list_tokens',
                                    'list_roles', 'list_hosts',
                                    'list_devices',
                                ],

    'show'      : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup show [--policy-limit <limit>] [--fields <field1,field2,field3>] [-z <size_limit>] [-a] [--limit <limit>] [--sort-by <attribute>] [--reverse] [--raw] [--csv] [--csv-sep <separator>] [accessgroup]'),
                    'cmd'   :   '--policy-limit :max_policies: --limit :limit: --fields :"output_fields": -z :max_len: --sort-by :"sort_by": --reverse :reverse=True: -a :show_all=True: --raw :header=False: --csv :csv=True: --csv-sep :"csv_sep": [|object|]',
                    '_help' :   {
                                    'cmd'                   : _('Show accessgroup(s)'),
                                    '-a'                    : _('Show all accessgroups.'),
                                    '-z <limit>'            : _('Limit output size'),
                                    '--fields f1,f2,f3'     : _('Output only given fields'),
                                    '--policy-limit <limit>': _('Output max policies.'),
                                    '--limit <limit>'       : _('Limit number of items shown per object.'),
                                    '--reverse'             : _('Reverse the output order.'),
                                    '--sort-by <attribute>' : _('Sort output by <attribute>.'),
                                    '--raw'                 : _('Output table without any headers/borders.'),
                                    '--csv'                 : _('Output table as CSV.'),
                                    '--csv-sep <separator>' : _('Separator between the CSV columns.'),
                                },
                },

    'list'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup list [--attribute attribute] [-a] [pattern]'),
                    'cmd'   :   '--attribute :"attribute": -a :show_all=True: ["search_regex"]',
                    '_help' :   {
                                    'cmd'                   : _('List accessgroups'),
                                    '-a'                    : _('List all accessgroups.'),
                                    '--attribute <attribute>' : _('Match the pattern against this attribute instead of the name.'),
                                },
                },

    'add'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup add {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Add new accessgroup'),
                                },
                },

    'del'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup del [--no-trash] {accessgroup}'),
                    'cmd'   :   '--no-trash :add_to_trash=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Delete accessgroup'),
                                    '--no-trash'            : _('Delete without moving the object to the trash.'),
                                },
                },

    'get_config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup get_config {accessgroup} {parameter}'),
                    'cmd'   :   '<|object|> <"parameter">',
                    '_help' :   {
                                    'cmd'                   : _('Get config parameter.'),
                                },
                },
    'show_oid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup show_oid [--full] {accessgroup}'),
                    'cmd'   :   '--full :full=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the OID of the object.'),
                                    '--full'                : _('Show the full OID.'),
                                },
                },
    'show_uuid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup show_uuid {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the UUID of the object.'),
                                },
                },
    'changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup changelog {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show object changelog.'),
                                },
                },
    'edit_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup edit_changelog {accessgroup} {entry_id} {comment}'),
                    'cmd'   :   '<|object|> <entry_id> <"comment">',
                    '_help' :   {
                                    'cmd'                   : _('Edit changelog entry comment.'),
                                },
                },
    'del_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup del_changelog {accessgroup} {entry_id}'),
                    'cmd'   :   '<|object|> <entry_id>',
                    '_help' :   {
                                    'cmd'                   : _('Remove changelog entry comment.'),
                                },
                },
    'clear_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup clear_changelog {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Clear object changelog.'),
                                },
                },

    'touch'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup touch {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : 'Touch accessgroup (e.g. migrate).',
                                },
                },

    'auto_disable'          : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup auto_disable {accessgroup} {time}'),
                    'cmd'   :   '<|object|> <auto_disable>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto disable value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                },
                },

    'auto_delete'           : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup auto_delete {accessgroup} {time}'),
                    'cmd'   :   '<|object|> <auto_delete>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto delete value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                },
                },

    'enable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup enable {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable accessgroup'),
                                },
                },

    'disable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup disable {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable accessgroup'),
                                },
                },

    'rename'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup rename {accessgroup} {new_name}'),
                    'cmd'   :   '<|object|> <"new_name">',
                    '_help' :   {
                                    'cmd'                   : _('Rename accessgroup'),
                                },
                },

     'config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup config [-d] [-a] {accessgroup} {param} [value]'),
                    'cmd'   :   '-d :delete=True: -a :append=True: <|object|> <"parameter"> [value]',
                    '_help' :   {
                                    'cmd'                   : _('Add config parameter to accessgroup.'),
                                    '-a'                    : _('Append value to config parameter.'),
                                    '-d'                    : _('Delete config parameter.'),
                                },
                },

    'show_config'      : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup show_config {accessgroup} [parameter]'),
                    'cmd'   :   '<|object|> ["parameter"]',
                    '_help' :   {
                                    'cmd'                   : _('Show accessgroup config parameters'),
                                },
                },

     'add_extension'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup add_extension {accessgroup} {extension}'),
                    'cmd'   :   '<|object|> <"extension">',
                    '_help' :   {
                                    'cmd'                   : _('Add extension to accessgroup'),
                                },
                },

     'remove_extension'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup remove_extension {accessgroup} {extension}'),
                    'cmd'   :   '<|object|> <"extension">',
                    '_help' :   {
                                    'cmd'                   : _('Remove extension from accessgroup'),
                                },
                },

     'add_attribute'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup add_attribute {accessgroup} {attribute}=[value]'),
                    'cmd'   :   '<|object|> <attribute>=[value]',
                    '_help' :   {
                                    'cmd'                   : _('Add (ldap) attribute to accessgroup'),
                                },
                },

     'del_attribute'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup del_attribute {accessgroup} {attribute}=[value]'),
                    'cmd'   :   '<|object|> <attribute>=[value]',
                    '_help' :   {
                                    'cmd'                   : _('Delete (ldap) attribute from accessgroup'),
                                },
                },

     'add_object_class'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup add_object_class {accessgroup} {object_class}'),
                    'cmd'   :   '<|object|> <"object_class">',
                    '_help' :   {
                                    'cmd'                   : _('Add (ldap) object class to accessgroup'),
                                },
                },

     'del_object_class'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup del_object_class {accessgroup} {object_class}'),
                    'cmd'   :   '<|object|> <"object_class">',
                    '_help' :   {
                                    'cmd'                   : _('Delete (ldap) object class from accessgroup'),
                                },
                },

     #'show_ldif'    : {
     #               '_cmd_usage_help' : 'Usage: otpme-accessgroup show_ldif {accessgroup}',
     #               'cmd'   :   '<|object|>',
     #               '_help' :   {
     #                               'cmd'                   : 'show ldif representation of accessgroup',
     #                           },
     #           },

    'add_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup add_acl {accessgroup} {role|token} {role_path|token_path} {acl[:value][,acl[:value]]}'),
                    'cmd'   :   '<|object|> <"owner_type"> <"owner_name"> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Add ACL to accessgroup'),
                                },
                },

    'del_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup del_acl {accessgroup} {acl[,acl]}'),
                    'cmd'   :   '<|object|> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Delete ACL from accessgroup'),
                                },
                },

     'list_acls'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup list_acls {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List ACLs set on this accessgroup.'),
                                },
                },


     'enable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup enable_acl_inheritance {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable ACL inheritance for accessgroup'),
                                },
                },

     'disable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup disable_acl_inheritance {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable ACL inheritance for accessgroup'),
                                },
                },

    'move'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup move [--keep-acls] {accessgroup} {unit}'),
                    'cmd'   :   '--keep-acls :keep_acls=True: <|object|> <"new_unit">',
                    '_help' :   {
                                    'cmd'                   : _('Change accessgroup\'s unit'),
                                    '--keep-acls'           : _('Keep object ACLs.')
                                },
                },

    'remove_orphans'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup remove_orphans {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Remove orphan UUIDs'),
                                },
                },

    'description'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup description {accessgroup} [description]'),
                    'cmd'   :   '<|object|> ["description"]',
                    '_help' :   {
                                    'cmd'                   : _('Set accessgroup description'),
                                },
                },

    'info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup info [--purpose <purpose>] [--language <language>] {accessgroup} [info]'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|> ["info"]',
                    '_help' :   {
                                    'cmd'                   : _('Set accessgroup info'),
                                    '--purpose <purpose>'   : _('Change info for purpose.'),
                                    '--language <lang>'     : _('Change info for language.'),
                                },
                },

    'dump_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup dump_info [--purpose <purpose>] [--language <language>] {accessgroup}'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Dump accessgroup info'),
                                    '--purpose <purpose>'   : _('Dump info for purpose.'),
                                    '--language <lang>'     : _('Dump info for language.'),
                                },
                },

    'show_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup show_info {accessgroup}'),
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
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup export [--password <password>] {accessgroup}'),
                    'cmd'   :   '--password :"password": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Export accessgroup config to stdout'),
                                    '--password <password>' : _('Encrypt object config with password.'),
                                },
                },

    'add_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup add_policy {accessgroup} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add policy to accessgroup'),
                                },
                    },

    'remove_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup remove_policy {accessgroup} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove policy from accessgroup'),
                                },
                    },

    'add_role'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup add_role [--auto-remove <time>] {accessgroup} {role}'),
                    'cmd'   :   '--auto-remove :"auto_remove": <|object|> <"role_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add role to accessgroup'),
                                    '--auto-remove <time>'  : _('Remove the role again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_role'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup remove_role {accessgroup} {role}'),
                    'cmd'   :   '<|object|> <"role_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove role from accessgroup'),
                                },
                },

    'list_auto_remove'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup list_auto_remove {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List the members that are removed at a set time.'),
                                },
                },

    'add_token'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup add_token [--skip-portal-token] [--auto-remove <time>] {accessgroup} {token} [token_options]'),
                    'cmd'   :   '--skip-portal-token :skip_portal_token=True: --auto-remove :"auto_remove": <|object|> <"token_path"> ["token_options"]',
                    '_help' :   {
                                    'cmd'                   : _('Add token to accessgroup.'),
                                    '--skip-portal-token'   : _('Do not add the tokens the SSO portal manages along with an SSO token.'),
                                    '--auto-remove <time>'  : _('Remove the token again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_token'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup remove_token [--skip-portal-token] {accessgroup} {token}'),
                    'cmd'   :   '--skip-portal-token :skip_portal_token=True: <|object|> <"token_path">',
                    '_help' :   {
                                    'cmd'                   : _('Remove token from accessgroup.'),
                                    '--skip-portal-token'   : _('Do not remove the tokens the SSO portal manages along with an SSO token.'),
                                },
                },

    'add_host'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup add_host [--auto-remove <time>] {accessgroup} {host}'),
                    'cmd'   :   '--auto-remove :"auto_remove": <|object|> <"host_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add host to accessgroup'),
                                    '--auto-remove <time>'  : _('Remove the host again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_host'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup remove_host {accessgroup} {host}'),
                    'cmd'   :   '<|object|> <"host_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove host from accessgroup'),
                                },
                },

    'add_device'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup add_device [--auto-remove <time>] {accessgroup} {device}'),
                    'cmd'   :   '--auto-remove :"auto_remove": <|object|> <"device_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add device to accessgroup'),
                                    '--auto-remove <time>'  : _('Remove the device again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_device'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup remove_device {accessgroup} {device}'),
                    'cmd'   :   '<|object|> <"device_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove device from accessgroup'),
                                },
                },

    'list_tokens'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup list_tokens [--return-type <type>] [--token-types <hotp,totp>] {accessgroup}'),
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
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup list_roles {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List assigned roles.'),
                                },
                    },

    'list_policies'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup list_policies [--return-type <type>] [--policy-types <type1,type2>] {accessgroup}'),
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

    'list_hosts'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup list_hosts {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List assigned hosts.'),
                                },
                    },

    'list_devices'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup list_devices {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List assigned devices.'),
                                },
                    },

    'enable_sessions'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup enable_sessions {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable sessions for accessgroup'),
                                },
                },

    'disable_sessions'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup disable_sessions {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable sessions for accessgroup'),
                                },
                },

    'enable_sotp_signing'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup enable_sotp_signing {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Require clients to sign the SOTP they authenticate with.'),
                                },
                },

    'disable_sotp_signing'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup disable_sotp_signing {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Do no longer require clients to sign their SOTP.'),
                                },
                },

    'enable_force_sotp_signing'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup enable_force_sotp_signing {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Require every user to sign the SOTP, not just those with a key.'),
                                },
                },

    'disable_force_sotp_signing'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup disable_force_sotp_signing {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Only require users with a stored sign public key to sign.'),
                                },
                },

    'update_sign_public_keys'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup update_sign_public_keys {accessgroup} [username]'),
                    'cmd'   :   '<|object|> ["username"]',
                    '_help' :   {
                                    'cmd'                   : _('Take over the current sign public keys of the token users.'),
                                },
                },

    'enable_timeout_pass_on'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup enable_timeout_pass_on {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable pass on of timeout values to child sessions'),
                                },
                },

    'disable_timeout_pass_on'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup disable_timeout_pass_on {accessgroup}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable pass on of timeout values to child sessions'),
                                },
                },

    'add_child_group'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup add_child_group {accessgroup} {accessgroup}'),
                    'cmd'   :   '<|object|> <"group_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add child accessgroup'),
                                },
                },

    'remove_child_group'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup remove_child_group {accessgroup} {accessgroup}'),
                    'cmd'   :   '<|object|> <"group_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove child accessgroup'),
                                },
                },

    'add_child_session'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup add_child_session {accessgroup} {accessgroup}'),
                    'cmd'   :   '<|object|> <"group_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add child session'),
                                },
                },

    'remove_child_session'   : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup remove_child_session {accessgroup} {accessgroup}'),
                    'cmd'   :   '<|object|> <"group_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove child session'),
                                },
                },

     'max_sessions'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup max_sessions {accessgroup} [max_sessions]'),
                    'cmd'   :   '<|object|> [max_sessions]',
                    '_help' :   {
                                    'cmd'                   : _('Set max sessions that will be created for this accessgroup'),
                                },
                },

     'relogin_timeout'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup relogin_timeout {accessgroup} [relogin_timeout]'),
                    'cmd'   :   '<|object|> ["relogin_timeout"]',
                    '_help' :   {
                                    'cmd'                   : _('Set relogin timeout for this accessgroup.'),
                                },
                },

     'max_fail'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup max_fail {accessgroup} [max_fail]'),
                    'cmd'   :   '<|object|> [max_fail]',
                    '_help' :   {
                                    'cmd'                   : _('Set max failed logins after a user gets locked for this accessgroup'),
                                },
                },

     'max_fail_reset'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup max_fail_reset {accessgroup} [reset_time]'),
                    'cmd'   :   '<|object|> ["reset_time"]',
                    '_help' :   {
                                    'cmd'                   : _('Set max fail reset time.'),
                                },
                },

     'unblock'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup unblock {accessgroup} {user}'),
                    'cmd'   :   '<|object|> <"username">',
                    '_help' :   {
                                    'cmd'                   : _('Remove the failed logins of a user in this accessgroup, also of a user of another site.'),
                                },
                },

     'timeout'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup timeout {accessgroup} [timeout]'),
                    'cmd'   :   '<|object|> ["timeout"]',
                    '_help' :   {
                                    'cmd'                   : _('Set session timeout'),
                                },
                },

     'unused_timeout'    : {
                    '_cmd_usage_help' : _('Usage: otpme-accessgroup unused_timeout {accessgroup} [unused_timeout]'),
                    'cmd'   :   '<|object|> ["unused_timeout"]',
                    '_help' :   {
                                    'cmd'                   : _('Set unused session timeout'),
                                },
                },
    }

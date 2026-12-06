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
    register_cmd_help(command="swbundle", help_dict=cmd_help)

cmd_help = {
    '_need_command'             : True,
    '_include_global_opts'      : True,
    '_usage_help'               : _("Usage: otpme-swbundle {command} [swbundle]"),

    'show'      : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle show [--policy-limit <limit>] [--fields <field1,field2,field3>] [-z <size_limit>] [-a] [--limit <limit>] [--sort-by <attribute>] [--reverse] [--raw] [--csv] [--csv-sep <separator>] [swbundle]'),
                    'cmd'   :   '--fields :"output_fields": -z :max_len: --sort-by :"sort_by": --reverse :reverse=True: -a :show_all=True: --raw :header=False: --csv :csv=True: --csv-sep :"csv_sep": --policy-limit :max_policies: --limit :limit: [|object|]',
                    '_help' :   {
                                    'cmd'                           : _('Show software bundle(s)'),
                                    '-a'                            : _('Show all software bundles.'),
                                    '-z <limit>'                    : _('Limit output size'),
                                    '--fields f1,f2,f3'             : _('Output only given fields'),
                                    '--reverse'                     : _('Reverse the output order.'),
                                    '--sort-by <attribute>'         : _('Sort output by <attribute>.'),
                                    '--raw'                         : _('Output table without any headers/borders.'),
                                    '--csv'                         : _('Output table as CSV.'),
                                    '--csv-sep <separator>'         : _('Separator between the CSV columns.'),
                                    '--policy-limit <limit>'        : _('Output <limit> assigned policies.'),
                                    '--limit <limit>'               : _('Limit number of items shown per object.'),
                                },
                },

    'list'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle list [--attribute attribute] [-a] [pattern]'),
                    'cmd'   :   '--attribute :"attribute": -a :show_all=True: ["search_regex"]',
                    '_help' :   {
                                    'cmd'                       : _('List software bundles.'),
                                    '-a'                        : _('List all software bundles.'),
                                    '--attribute <attribute>'   : _('Match the pattern against this attribute instead of the name.')
                                },
                },

    'add'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle add {swbundle}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                           : _('Add new software bundle.'),
                                },
                },

    'del'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle del [--no-trash] {swbundle}'),
                    'cmd'   :   '--no-trash :add_to_trash=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Delete software bundle.'),
                                    '--no-trash'            : _('Delete without moving the object to the trash.'),
                                },
                },

    'add_package'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle add_package [--os <os>] [--os-version <os_version>] {swbundle} {package[=version]}'),
                    'cmd'   :   '--os :"os_name": --os-version :"os_version": <|object|> <"package">',
                    '_help' :   {
                                    'cmd'                           : _('Add package to software bundle. A version is installed exactly as given.'),
                                    '--os <os>'                     : _('Only for this OS, e.g. debian.'),
                                    '--os-version <os_version>'     : _('Only for this OS version, e.g. debian-12.'),
                                },
                },

    'remove_package'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle remove_package [--os <os>] [--os-version <os_version>] {swbundle} {package[=version]}'),
                    'cmd'   :   '--os :"os_name": --os-version :"os_version": <|object|> <"package">',
                    '_help' :   {
                                    'cmd'                           : _('Remove package from software bundle.'),
                                    '--os <os>'                     : _('The package added for this OS.'),
                                    '--os-version <os_version>'     : _('The package added for this OS version.'),
                                },
                },

    'list_packages'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle list_packages [-r] {swbundle}'),
                    'cmd'   :   '-r :recursive=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List the packages of the software bundle.'),
                                    '-r'                    : _('Also those of the bundles it takes in.'),
                                },
                },

    'add_bundle'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle add_bundle {swbundle} {member_swbundle}'),
                    'cmd'   :   '<|object|> <"bundle_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add a software bundle to this one. This one gets its packages too.'),
                                },
                },

    'remove_bundle'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle remove_bundle {swbundle} {member_swbundle}'),
                    'cmd'   :   '<|object|> <"bundle_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove a software bundle from this one.'),
                                },
                },

    'list_bundles'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle list_bundles [-r] {swbundle}'),
                    'cmd'   :   '-r :recursive=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List the software bundles that were added to this one.'),
                                    '-r'                    : _('Also those added to them, and so on.'),
                                },
                },

    'add_user'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle add_user {swbundle} {user}'),
                    'cmd'   :   '<|object|> <"user_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add user to software bundle.'),
                                },
                },

    'remove_user'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle remove_user {swbundle} {user}'),
                    'cmd'   :   '<|object|> <"user_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove user from software bundle.'),
                                },
                },

    'list_users'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle list_users {swbundle}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List the users of the software bundle.'),
                                },
                },

    'list_auto_remove'   : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle list_auto_remove {swbundle}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List the members that are removed at a set time.'),
                                },
                },

    'add_host'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle add_host [--auto-remove <time>] {swbundle} {host}'),
                    'cmd'   :   '--auto-remove :"auto_remove": <|object|> <"host_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add host to software bundle.'),
                                    '--auto-remove <time>'  : _('Remove the host again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_host'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle remove_host {swbundle} {host}'),
                    'cmd'   :   '<|object|> <"host_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove host from software bundle.'),
                                },
                },

    'list_hosts'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle list_hosts {swbundle}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List the hosts of the software bundle.'),
                                },
                },

    'config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle config [-d] [-a] {swbundle} {param} [value]'),
                    'cmd'   :   '-d :delete=True: -a :append=True: <|object|> <"parameter"> [value]',
                    '_help' :   {
                                    'cmd'                   : _('Add config parameter to software bundle.'),
                                    '-a'                    : _('Append value to config parameter.'),
                                    '-d'                    : _('Delete config parameter.'),
                                },
                },

    'get_config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle get_config {swbundle} {parameter}'),
                    'cmd'   :   '<|object|> <"parameter">',
                    '_help' :   {
                                    'cmd'                   : _('Get config parameter.'),
                                },
                },
    'show_config'      : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle show_config {swbundle} [parameter]'),
                    'cmd'   :   '<|object|> ["parameter"]',
                    '_help' :   {
                                    'cmd'                   : _('Show software bundle config parameters'),
                                },
                },

    'show_oid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle show_oid [--full] {swbundle}'),
                    'cmd'   :   '--full :full=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the OID of the object.'),
                                    '--full'                : _('Show the full OID.'),
                                },
                },
    'show_uuid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle show_uuid {swbundle}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the UUID of the object.'),
                                },
                },
    'changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle changelog {swbundle}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show object changelog.'),
                                },
                },

    'edit_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle edit_changelog {swbundle} {entry_id} {comment}'),
                    'cmd'   :   '<|object|> <entry_id> <"comment">',
                    '_help' :   {
                                    'cmd'                   : _('Edit changelog entry comment.'),
                                },
                },

    'del_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle del_changelog {swbundle} {entry_id}'),
                    'cmd'   :   '<|object|> <entry_id>',
                    '_help' :   {
                                    'cmd'                   : _('Remove changelog entry comment.'),
                                },
                },

    'clear_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle clear_changelog {swbundle}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Clear object changelog.'),
                                },
                },

    'touch'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle touch {swbundle}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Touch software bundle (e.g. migrate).'),
                                },
                },

    'auto_disable'          : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle auto_disable {swbundle} {time}'),
                    'cmd'   :   '<|object|> <auto_disable>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto disable value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                },
                },

    'auto_delete'           : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle auto_delete {swbundle} {time}'),
                    'cmd'   :   '<|object|> <auto_delete>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto delete value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                },
                },

    'enable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle enable {swbundle}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable software bundle.'),
                                },
                },

    'disable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle disable {swbundle}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable software bundle.'),
                                },
                },

    'rename'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle rename {swbundle} {new_name}'),
                    'cmd'   :   '<|object|> <"new_name">',
                    '_help' :   {
                                    'cmd'                   : _('Rename software bundle.'),
                                },
                },

    'add_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle add_acl {swbundle} {role|token} {role_path|token_path} {acl[:value][,acl[:value]]}'),
                    'cmd'   :   '<|object|> <"owner_type"> <"owner_name"> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Add ACL to software bundle.'),
                                },
                },

    'del_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle del_acl {swbundle} {acl[,acl]}'),
                    'cmd'   :   '<|object|> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Delete ACL from software bundle.'),
                                },
                },

     'list_acls'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle list_acls {swbundle}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List ACLs set on this software bundle.'),
                                },
                },

     'enable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle enable_acl_inheritance {swbundle}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable ACL inheritance for software bundle.'),
                                },
                },

     'disable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle disable_acl_inheritance {swbundle}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable ACL inheritance for software bundle.'),
                                },
                },

    'move'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle move [--keep-acls] {swbundle} {unit}'),
                    'cmd'   :   '--keep-acls :keep_acls=True: <|object|> <"new_unit">',
                    '_help' :   {
                                    'cmd'                   : _('Change software bundle unit.'),
                                    '--keep-acls'           : _('Keep object ACLs.')
                                },
                },

    'remove_orphans'   : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle remove_orphans {swbundle}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Remove orphan UUIDs.'),
                                },
                },

    'description'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle description {swbundle} [description]'),
                    'cmd'   :   '<|object|> ["description"]',
                    '_help' :   {
                                    'cmd'                   : _('Set software bundle description.'),
                                },
                },

    'info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle info [--purpose <purpose>] [--language <language>] {swbundle} [info]'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|> ["info"]',
                    '_help' :   {
                                    'cmd'                   : _('Set software bundle info'),
                                    '--purpose <purpose>'   : _('Change info for purpose.'),
                                    '--language <lang>'     : _('Change info for language.'),
                                },
                },

    'dump_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle dump_info [--purpose <purpose>] [--language <language>] {swbundle}'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Dump software bundle info'),
                                    '--purpose <purpose>'   : _('Dump info for purpose.'),
                                    '--language <lang>'     : _('Dump info for language.'),
                                },
                },

    'show_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle show_info {swbundle}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the languages that have an info'),
                                },
                },

    '_show_config'    : {
                    'cmd'   :   '<|object|>',
                },

    'export'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle export [--password <password>] {swbundle}'),
                    'cmd'   :   '--password :"password": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Export software bundle config to stdout.'),
                                    '--password <password>' : _('Encrypt object config with password.'),
                                },
                },

    'add_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle add_policy {swbundle} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add policy to software bundle.'),
                                },
                },

    'remove_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle remove_policy {swbundle} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove policy from software bundle.'),
                                },
                },

    'list_policies'   : {
                    '_cmd_usage_help' : _('Usage: otpme-swbundle list_policies [--return-type <type>] [--policy-types <type1,type2>] {swbundle}'),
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
    }

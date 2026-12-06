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
    register_cmd_help(command="dictionary", help_dict=cmd_help)

cmd_help = {
    '_need_command'             : True,
    '_include_global_opts'      : True,
    '_usage_help'               : _("Usage: otpme-dictionary {command} [dict_name]"),

    'show'      : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary show [--policy-limit <limit>] [--fields <field1,field2,field3>] [-z <size_limit>] [-a] [--limit <limit>] [--sort-by <attribute>] [--reverse] [--raw] [--csv] [--csv-sep <separator>] [dict_name]'),
                    'cmd'   :   '--policy-limit :max_policies: --limit :limit: --fields :"output_fields": -z :max_len: --sort-by :"sort_by": --reverse :reverse=True: -a :show_all=True: --raw :header=False: --csv :csv=True: --csv-sep :"csv_sep": [|object|]',
                    '_help' :   {
                                    'cmd'                   : _('Show dictionaries'),
                                    '-a'                    : _('Show all dictionaries.'),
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
                    '_cmd_usage_help' : _('Usage: otpme-dictionary list [--attribute attribute] [-a] [pattern]'),
                    'cmd'   :   '--attribute :"attribute": -a :show_all=True: ["search_regex"]',
                    '_help' :   {
                                    'cmd'                       : _('List dictionaries.'),
                                    '-a'                        : _('List all dictionaries.'),
                                    '--attribute <attribute>'   : _('Match the pattern against this attribute instead of the name.')
                                },
                },

    'add'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary add {dict_name} [dict_type]'),
                    'cmd'   :   '<|object|> ["dict_type"]',
                    '_help' :   {
                                    'cmd'                   : _('Add new dictionary'),
                                },
                },

    'del'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary del [--no-trash] {dict_name}'),
                    'cmd'   :   '--no-trash :add_to_trash=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Delete dictionary'),
                                    '--no-trash'            : _('Delete without moving the object to the trash.'),
                                },
                },

    'get_config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary get_config {dictionary} {parameter}'),
                    'cmd'   :   '<|object|> <"parameter">',
                    '_help' :   {
                                    'cmd'                   : _('Get config parameter.'),
                                },
                },
    'config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary config [-d] [-a] {dictionary} {param} [value]'),
                    'cmd'   :   '-d :delete=True: -a :append=True: <|object|> <"parameter"> [value]',
                    '_help' :   {
                                    'cmd'                   : _('Add config parameter to dictionary.'),
                                    '-a'                    : _('Append value to config parameter.'),
                                    '-d'                    : _('Delete config parameter.'),
                                },
                },
    'show_config'      : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary show_config {dictionary} [parameter]'),
                    'cmd'   :   '<|object|> ["parameter"]',
                    '_help' :   {
                                    'cmd'                   : _('Show dictionary config parameters'),
                                },
                },
    'show_oid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary show_oid [--full] {dictionary}'),
                    'cmd'   :   '--full :full=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the OID of the object.'),
                                    '--full'                : _('Show the full OID.'),
                                },
                },
    'show_uuid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary show_uuid {dictionary}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the UUID of the object.'),
                                },
                },
    'changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary changelog {dictionary}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show object changelog.'),
                                },
                },
    'edit_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary edit_changelog {dictionary} {entry_id} {comment}'),
                    'cmd'   :   '<|object|> <entry_id> <"comment">',
                    '_help' :   {
                                    'cmd'                   : _('Edit changelog entry comment.'),
                                },
                },
    'del_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary del_changelog {dictionary} {entry_id}'),
                    'cmd'   :   '<|object|> <entry_id>',
                    '_help' :   {
                                    'cmd'                   : _('Remove changelog entry comment.'),
                                },
                },
    'clear_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary clear_changelog {dictionary}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Clear object changelog.'),
                                },
                },

    'touch'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary touch {dictionary}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Touch dictionary (e.g. migrate).'),
                                },
                },

    'auto_disable'          : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary auto_disable {dictionary} {time}'),
                    'cmd'   :   '<|object|> <auto_disable>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto disable value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                },
                },

    'auto_delete'           : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary auto_delete {dictionary} {time}'),
                    'cmd'   :   '<|object|> <auto_delete>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto delete value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                },
                },

    'enable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary enable {dict_name}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable dictionary'),
                                },
                },

    'disable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary disable {dict_name}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable dictionary'),
                                },
                },

    'rename'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary rename {dict_name} {new_name}'),
                    'cmd'   :   '<|object|> <"new_name">',
                    '_help' :   {
                                    'cmd'                   : _('Rename dictionary'),
                                },
                },

    'add_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary add_acl {dict_name} {role|token} {role_path|token_path} {acl[:value][,acl[:value]]}'),
                    'cmd'   :   '<|object|> <"owner_type"> <"owner_name"> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Add ACL to dictionary'),
                                },
                },

    'del_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary del_acl {dict_name} {acl[,acl]}'),
                    'cmd'   :   '<|object|> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Delete ACL from dictionary'),
                                },
                },

     'list_acls'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary list_acls {dict_name}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List ACLs set on this dictionary.'),
                                },
                },


     'enable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary enable_acl_inheritance {dict_name}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable ACL inheritance for dictionary'),
                                },
                },


     'disable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary disable_acl_inheritance {dict_name}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable ACL inheritance for dictionary'),
                                },
                },


    'move'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary move [--keep-acls] {dict_name} {unit}'),
                    'cmd'   :   '--keep-acls :keep_acls=True: <|object|> <"new_unit">',
                    '_help' :   {
                                    'cmd'                   : _('Change dictionary\'s unit'),
                                    '--keep-acls'           : _('Keep object ACLs.')
                                },
                },


    'description'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary description {dict_name} [description]'),
                    'cmd'   :   '<|object|> ["description"]',
                    '_help' :   {
                                    'cmd'                   : _('Set dictionary description'),
                                },
                },

    'info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary info [--purpose <purpose>] [--language <language>] {dict_name} [info]'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|> ["info"]',
                    '_help' :   {
                                    'cmd'                   : _('Set dictionary info'),
                                    '--purpose <purpose>'   : _('Change info for purpose.'),
                                    '--language <lang>'     : _('Change info for language.'),
                                },
                },

    'dump_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary dump_info [--purpose <purpose>] [--language <language>] {dict_name}'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Dump dictionary info'),
                                    '--purpose <purpose>'   : _('Dump info for purpose.'),
                                    '--language <lang>'     : _('Dump info for language.'),
                                },
                },

    'show_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary show_info {dict_name}'),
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
                    '_cmd_usage_help' : _('Usage: otpme-dictionary export [--password <password>] {dict_name}'),
                    'cmd'   :   '--password :"password": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Export dictionary config to stdout'),
                                    '--password <password>' : _('Encrypt object config with password.'),
                                },
                },

    'remove_orphans'   : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary remove_orphans {dictionary}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Remove orphan UUIDs'),
                                },
                },

    'add_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary add_policy {dictionary} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add policy to dictionary'),
                                },
                },

    'remove_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary remove_policy {dictionary} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove policy from dictionary'),
                                },
                },

    'list_policies'   : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary list_policies [--return-type <type>] [--policy-types <type1,type2>] {dictionary}'),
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
    'word_learning'   : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary word_learning {dict_name} {file}'),
                    'cmd'   :   '<|object|> ["dict_file"]',
                    '_help' :   {
                                    'cmd'                   : _('Build the entries of a guessing dictionary from the words of a file'),
                                },
                },


    'word_import'   : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary word_import {dict_name} {file}'),
                    'cmd'   :   '<|object|> ["dict_file"]',
                    '_help' :   {
                                    'cmd'                   : _('Import words from file'),
                                },
                },

    'word_export'   : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary word_export {dict_name}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Export words to stdout'),
                                },
                },

    'clear'         : {
                    '_cmd_usage_help' : _('Usage: otpme-dictionary clear {dict_name}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Remove all dictionary data'),
                                },
                },
    }

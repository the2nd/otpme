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
    register_cmd_help(command="share", help_dict=cmd_help)

cmd_help = {
    '_need_command'             : True,
    '_include_global_opts'      : True,
    '_usage_help'               : _("Usage: otpme-share {command} [share]"),

    'show'      : {
                    '_cmd_usage_help' : _('Usage: otpme-share show [--policy-limit <limit>] [--node-limit <limit>] [--host-limit <limit>] [--group-limit <limit>] [--pool-limit <limit>] [--token-limit <limit>] [--role-limit <limit>] [--fields <field1,field2,field3>] [-z <size_limit>] [-a] [--limit <limit>] [--sort-by <attribute>] [--reverse] [--raw] [--csv] [--csv-sep <separator>] [share]'),
                    'cmd'   :   '--fields :"output_fields": -z :max_len: --sort-by :"sort_by": --reverse :reverse=True: -a :show_all=True: --raw :header=False: --csv :csv=True: --csv-sep :"csv_sep": --node-limit :max_nodes: --host-limit :max_hosts: --group-limit :max_groups: --pool-limit :max_pools: --token-limit :max_tokens: --role-limit :max_roles: --policy-limit :max_policies: --limit :limit: [|object|]',
                    '_help' :   {
                                    'cmd'                           : _('Show share(s)'),
                                    '-a'                            : _('Show all shares.'),
                                    '-z <limit>'                    : _('Limit output size'),
                                    '--fields f1,f2,f3'             : _('Output only given fields'),
                                    '--reverse'                     : _('Reverse the output order.'),
                                    '--sort-by <attribute>'         : _('Sort output by <attribute>.'),
                                    '--raw'                         : _('Output table without any headers/borders.'),
                                    '--csv'                         : _('Output table as CSV.'),
                                    '--csv-sep <separator>'         : _('Separator between the CSV columns.'),
                                    '--node-limit <limit>'          : _('Output <limit> member nodes.'),
                                    '--host-limit <limit>'          : _('Output <limit> member hosts.'),
                                    '--pool-limit <limit>'          : _('Output <limit> member pools.'),
                                    '--token-limit <limit>'         : _('Output <limit> member tokens.'),
                                    '--role-limit <limit>'          : _('Output <limit> member roles.'),
                                    '--group-limit <limit>'         : _('Output <limit> member groups.'),
                                    '--policy-limit <limit>'        : _('Output <limit> assigned policies.'),
                                    '--limit <limit>'               : _('Limit number of items shown per object.'),
                                },
                },

    'list'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share list [--attribute attribute] [-a] [pattern]'),
                    'cmd'   :   '--attribute :"attribute": -a :show_all=True: ["search_regex"]',
                    '_help' :   {
                                    'cmd'                       : _('List shares.'),
                                    '-a'                        : _('List all shares.'),
                                    '--attribute <attribute>'   : _('Match the pattern against this attribute instead of the name.')
                                },
                },

    'add'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share add [--force-group <group>] [--force-directory-mode <mode>] [--force-create-mode <mode>] [--crypt] [--no-key-gen] [--block-size <block_size>] [--home-share] [--home-share-uid] [--restore <restore_share>] [--restore-token <token>] [--no-mount-token] {share}'),
                    'cmd'   :   '--force-group :"force_group": --force-directory-mode :"force_directory_mode": --force-create-mode :"force_create_mode": --crypt :encrypted=True: --no-key-gen :no_key_gen=True: --block-size :block_size: --home-share :home_share=True: --home-share-uid :home_share_uid=True: --restore :"restore_share": --restore-token :"restore_token": --no-mount-token :no_mount_token=True: <|object|>',
                    '_help' :   {
                                    'cmd'                           : _('Add new share.'),
                                    '--home-share'                  : _('Add home share (subdirs are user UUID named.).'),
                                    '--home-share-uid'              : _('Add home share. (subdirs are user uid named.)'),
                                    '--force-group <group>'         : _('Force group.'),
                                    '--force-create-mode <mode>'    : _('Force create mode.'),
                                    '--force-directory-mode <mode>' : _('Force directory mode.'),
                                    '--crypt'                       : _('Add encrypted share.'),
                                    '--no-key-gen'                  : _('Don\'t generate AES key.'),
                                    '--block-size <blocksize>'      : _('Encrypted share block size (default 4096).'),
                                    '--restore <restore_share>'     : _('Add a restore share that shows the backups of <restore_share>.'),
                                    '--restore-token <token>'       : _('Token of <restore_share> that may mount the restore share.'),
                                    '--no-mount-token'              : _('Add the token of --crypt or --restore-token as a no mount token.'),
                                },
                },

    'del'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share del [--share-notify] [--no-share-notify] [--persist-mount] [--no-persist-mount] [--no-trash] {share}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --persist-mount :persist_mount=True: --no-persist-mount :persist_mount=False: --no-trash :add_to_trash=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Delete share.'),
                                    '--no-trash'            : _('Delete without moving the object to the trash.'),
                                    '--share-notify'        : _('Send unmount notification to all online hosts.'),
                                    '--no-share-notify'     : _('Dont send unmount notification to all online hosts.'),
                                    '--persist-mount'       : _('Also remove persisted share mount on hosts.'),
                                    '--no-persist-mount'    : _('Keep persisted share mount on hosts (transient unmount only).'),
                                },
                },

    'get_config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share get_config {share} {parameter}'),
                    'cmd'   :   '<|object|> <"parameter">',
                    '_help' :   {
                                    'cmd'                   : _('Get config parameter.'),
                                },
                },

    'touch'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share touch {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Touch share (e.g. migrate).'),
                                },
                },

    'auto_disable'          : {
                    '_cmd_usage_help' : _('Usage: otpme-share auto_disable [-u] {share} {time}'),
                    'cmd'   :   '-u :unused=True: <|object|> <auto_disable>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto disable value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                    '-u'                    : _('Disable object if it was unused for the given time.'),
                                },
                },

    'auto_delete'           : {
                    '_cmd_usage_help' : _('Usage: otpme-share auto_delete [-u] {share} {time}'),
                    'cmd'   :   '-u :unused=True: <|object|> <auto_delete>',
                    '_help' :   {
                                    'cmd'                   : _('Change auto delete value (e.g "+30D" or "09:53 13.06.2023", 0 removes it).'),
                                    '-u'                    : _('Delete object if it was unused for the given time.'),
                                },
                },

    'show_oid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share show_oid [--full] {share}'),
                    'cmd'   :   '--full :full=True: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the OID of the object.'),
                                    '--full'                : _('Show the full OID.'),
                                },
                },
    'show_uuid'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share show_uuid {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the UUID of the object.'),
                                },
                },
    'changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share changelog {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show object changelog.'),
                                },
                },

    'edit_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share edit_changelog {share} {entry_id} {comment}'),
                    'cmd'   :   '<|object|> <entry_id> <"comment">',
                    '_help' :   {
                                    'cmd'                   : _('Edit changelog entry comment.'),
                                },
                },

    'del_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share del_changelog {share} {entry_id}'),
                    'cmd'   :   '<|object|> <entry_id>',
                    '_help' :   {
                                    'cmd'                   : _('Remove changelog entry comment.'),
                                },
                },
    'clear_changelog'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share clear_changelog {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Clear object changelog.'),
                                },
                },

    'root_dir'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share root_dir {share} {/root/dir}'),
                    'cmd'   :   '<|object|> <"root_dir">',
                    '_help' :   {
                                    'cmd'                   : _('Set share root dir.'),
                                },
                },

    'force_group'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share force_group {share} [group]'),
                    'cmd'   :   '<|object|> ["group_name"]',
                    '_help' :   {
                                    'cmd'                   : _('Files and directories will always be owned by group. Without a group the forced group is removed.'),
                                },
                },

    'force_create_mode'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share force_create_mode {share} {create_mode}'),
                    'cmd'   :   '<|object|> <create_mode>',
                    '_help' :   {
                                    'cmd'                   : _('Set share file create mode.'),
                                },
                },

    'force_directory_mode'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share force_directory_mode {share} {create_mode}'),
                    'cmd'   :   '<|object|> <create_mode>',
                    '_help' :   {
                                    'cmd'                   : _('Set share directory create mode.'),
                                },
                },

    'home_share_permissions'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share home_share_permissions {share} {permissions}'),
                    'cmd'   :   '<|object|> <permissions>',
                    '_help' :   {
                                    'cmd'                   : _('Set mode the home share subdirs are created with (e.g. 0o750).'),
                                },
                },

     'enable_ro'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share enable_ro {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Make share readonly.'),
                                },
                },


     'disable_ro'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share disable_ro {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Make share read-write.'),
                                },
                },

     'enable_sotp_signing'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share enable_sotp_signing {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Require clients to sign the SOTP they authenticate with.'),
                                },
                },


     'disable_sotp_signing'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share disable_sotp_signing {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Do no longer require clients to sign their SOTP.'),
                                },
                },


     'mount_timeout'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share mount_timeout {share} {mount_timeout}'),
                    'cmd'   :   '<|object|> <"mount_timeout">',
                    '_help' :   {
                                    'cmd'                   : _('Set the timeout a mount drops its unused connection after (0 to disable).'),
                                },
                },


     'update_sign_public_keys'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share update_sign_public_keys {share} [username]'),
                    'cmd'   :   '<|object|> ["username"]',
                    '_help' :   {
                                    'cmd'                   : _('Take over the current sign public keys of the token users.'),
                                },
                },

    'get_share_key'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share get_share_key {share} {user}'),
                    'cmd'   :   '<|object|> <"username">',
                    '_help' :   {
                                    'cmd'                   : _('Get encrypted share key from share.'),
                                },
                },



    'enable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share enable [--share-notify] [--no-share-notify] [--persist-mount] [--no-persist-mount] {share}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --persist-mount :persist_mount=True: --no-persist-mount :persist_mount=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable share.'),
                                    '--share-notify'        : _('Send notification to all online hosts on new share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on new share permissions.'),
                                    '--persist-mount'       : _('Persist new share mount on hosts.'),
                                    '--no-persist-mount'    : _('Do not persist new share mount on hosts.'),
                                },
                },

    'disable'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share disable [--share-notify] [--no-share-notify] [--persist-mount] [--no-persist-mount] {share}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --persist-mount :persist_mount=True: --no-persist-mount :persist_mount=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable share.'),
                                    '--share-notify'        : _('Send notification to all online hosts on revoked share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on revoked share permissions.'),
                                    '--persist-mount'       : _('Also remove persisted share mount on hosts.'),
                                    '--no-persist-mount'    : _('Keep persisted share mount on hosts (transient unmount only).'),
                                },
                },

    'rename'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share rename {share} {new_name}'),
                    'cmd'   :   '<|object|> <"new_name">',
                    '_help' :   {
                                    'cmd'                   : _('Rename share.'),
                                },
                },

    'mount_script'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share mount_script {share} {mount_script} -- [script_options]'),
                    'cmd'   :   '<|object|> <"mount_script"> ["script_options"]',
                    '_help' :   {
                                    'cmd'                   : _('Change share mount script'),
                                },
                },

    'enable_mount_script'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share enable_mount_script {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable share mount script'),
                                },
                },

    'disable_mount_script'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share disable_mount_script {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable share mount script'),
                                },
                },

    'add_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share add_acl {share} {role|token} {role_path|token_path} {acl[:value][,acl[:value]]}'),
                    'cmd'   :   '<|object|> <"owner_type"> <"owner_name"> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Add ACL to share.'),
                                },
                },

    'del_acl'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share del_acl {share} {acl[,acl]}'),
                    'cmd'   :   '<|object|> <[acls]>',
                    '_help' :   {
                                    'cmd'                   : _('Delete ACL from share.'),
                                },
                },

     'list_acls'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share list_acls {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List ACLs set on this share.'),
                                },
                },


     'enable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share enable_acl_inheritance {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Enable ACL inheritance for share.'),
                                },
                },


     'disable_acl_inheritance'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share disable_acl_inheritance {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Disable ACL inheritance for share.'),
                                },
                },


    'move'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share move [--keep-acls] {share} {unit}'),
                    'cmd'   :   '--keep-acls :keep_acls=True: <|object|> <"new_unit">',
                    '_help' :   {
                                    'cmd'                   : _('Change share unit.'),
                                    '--keep-acls'           : _('Keep object ACLs.')
                                },
                },


    'remove_orphans'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share remove_orphans {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Remove orphan UUIDs.'),
                                },
                },


    'description'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share description {share} [description]'),
                    'cmd'   :   '<|object|> ["description"]',
                    '_help' :   {
                                    'cmd'                   : _('Set share description.'),
                                },
                },

    'info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share info [--purpose <purpose>] [--language <language>] {share} [info]'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|> ["info"]',
                    '_help' :   {
                                    'cmd'                   : _('Set share info'),
                                    '--purpose <purpose>'   : _('Change info for purpose.'),
                                    '--language <lang>'     : _('Change info for language.'),
                                },
                },

    'dump_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share dump_info [--purpose <purpose>] [--language <language>] {share}'),
                    'cmd'   :   '--purpose :"purpose": --language :"language": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Dump share info'),
                                    '--purpose <purpose>'   : _('Dump info for purpose.'),
                                    '--language <lang>'     : _('Dump info for language.'),
                                },
                },

    'show_info'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share show_info {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Show the languages that have an info'),
                                },
                },

     'config'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share config [-d] [-a] {share} {param} [value]'),
                    'cmd'   :   '-d :delete=True: -a :append=True: <|object|> <"parameter"> [value]',
                    '_help' :   {
                                    'cmd'                   : _('Add config parameter to share.'),
                                    '-a'                    : _('Append value to config parameter.'),
                                    '-d'                    : _('Delete config parameter.'),
                                },
                },

    'show_config'      : {
                    '_cmd_usage_help' : _('Usage: otpme-share show_config {share} [parameter]'),
                    'cmd'   :   '<|object|> ["parameter"]',
                    '_help' :   {
                                    'cmd'                   : _('Show share\'s config parameters'),
                                },
                },

    '_show_config'    : {
                    'cmd'   :   '<|object|>',
                },

    'export'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share export [--password <password>] {share}'),
                    'cmd'   :   '--password :"password": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Export share config to stdout.'),
                                    '--password <password>' : _('Encrypt object config with password.'),
                                },
                },

    'add_pool'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share add_pool {share} {pool}'),
                    'cmd'   :   '<|object|> <"pool_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add pool to share.'),
                                },
                },

    'remove_pool'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share remove_pool {share} {pool}'),
                    'cmd'   :   '<|object|> <"pool_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove pool from share.'),
                                },
                },

    'add_host'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share add_host [--share-notify] [--no-share-notify] [--persist-mount] [--no-persist-mount] [--auto-remove <time>] {share} {host}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --persist-mount :persist_mount=True: --no-persist-mount :persist_mount=False: --auto-remove :"auto_remove": <|object|> <"host_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add host to share.'),
                                    '--share-notify'        : _('Send notification to all online hosts on new share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on new share permissions.'),
                                    '--persist-mount'       : _('Persist new share mount on hosts.'),
                                    '--no-persist-mount'    : _('Do not persist new share mount on hosts.'),
                                    '--auto-remove <time>'  : _('Remove the host again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_host'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share remove_host [--share-notify] [--no-share-notify] [--persist-mount] [--no-persist-mount] {share} {host}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --persist-mount :persist_mount=True: --no-persist-mount :persist_mount=False: <|object|> <"host_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove host from share.'),
                                    '--share-notify'        : _('Send notification to all online hosts on revoked share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on revoked share permissions.'),
                                    '--persist-mount'       : _('Also remove persisted share mount on hosts.'),
                                    '--no-persist-mount'    : _('Keep persisted share mount on hosts (transient unmount only).'),
                                },
                },

    'limit_hosts'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share limit_hosts [--share-notify] [--no-share-notify] [--persist-mount] [--no-persist-mount] {share}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --persist-mount :persist_mount=True: --no-persist-mount :persist_mount=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Limit share access to assigned host (groups).'),
                                    '--share-notify'        : _('Send notification to all online hosts on revoked share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on revoked share permissions.'),
                                    '--persist-mount'       : _('Also remove persisted share mount on hosts.'),
                                    '--no-persist-mount'    : _('Keep persisted share mount on hosts (transient unmount only).'),
                                },
                },

    'unlimit_hosts'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share unlimit_hosts [--share-notify] [--no-share-notify] [--persist-mount] [--no-persist-mount] {share}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --persist-mount :persist_mount=True: --no-persist-mount :persist_mount=False: <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('Unlimit share access.'),
                                    '--share-notify'        : _('Send notification to all online hosts on new share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on new share permissions.'),
                                    '--persist-mount'       : _('Persist new share mount on hosts.'),
                                    '--no-persist-mount'    : _('Do not persist new share mount on hosts.'),
                                },
                },

    'add_node'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share add_node {share} {node}'),
                    'cmd'   :   '<|object|> <"node_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add node to share.'),
                                },
                },

    'remove_node'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share remove_node {share} {node}'),
                    'cmd'   :   '<|object|> <"node_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove node from share.'),
                                },
                },

    'add_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share add_policy {share} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add policy to share.'),
                                },
                },

    'remove_policy'    : {
                    '_cmd_usage_help' : _('Usage: otpme-share remove_policy {share} {policy}'),
                    'cmd'   :   '<|object|> <"policy_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove policy from share.'),
                                },
                },

    'add_master_password_token'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share add_master_password_token [--auto-remove <time>] {share} {token}'),
                    'cmd'   :   '--auto-remove :"auto_remove": <|object|> <"token_path">',
                    '_help' :   {
                                    'cmd'                   : _('Allow token to mount share with master password.'),
                                    '--auto-remove <time>'  : _('Remove the token again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_master_password_token'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share remove_master_password_token {share} {token}'),
                    'cmd'   :   '<|object|> <"token_path">',
                    '_help' :   {
                                    'cmd'                   : _('Remove master password token from share.'),
                                },
                },

    'add_root_mount_token'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share add_root_mount_token [--share-notify] [--no-share-notify] [--persist-mount] [--no-persist-mount] [--auto-remove <time>] {share} {token}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --persist-mount :persist_mount=True: --no-persist-mount :persist_mount=False: --auto-remove :"auto_remove": <|object|> <"token_path">',
                    '_help' :   {
                                    'cmd'                   : _('Let token mount the share root of a home share (access to all home dirs).'),
                                    '--share-notify'        : _('Send notification to all online hosts on new share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on new share permissions.'),
                                    '--persist-mount'       : _('Persist new share mount on hosts.'),
                                    '--no-persist-mount'    : _('Do not persist new share mount on hosts.'),
                                    '--auto-remove <time>'  : _('Remove the token again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'add_no_mount_token'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share add_no_mount_token [--auto-remove <time>] {share} {token}'),
                    'cmd'   :   '--auto-remove :"auto_remove": <|object|> <"token_path">',
                    '_help' :   {
                                    'cmd'                   : _('Add token that does not get the share mounted automatically.'),
                                    '--auto-remove <time>'  : _('Remove the token again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_no_mount_token'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share remove_no_mount_token [--remove-share-key] [--keep-share-key] [--share-notify] [--no-share-notify] [--persist-mount] [--no-persist-mount] {share} {token}'),
                    'cmd'   :   '--keep-share-key :keep_share_key=True: --remove-share-key :keep_share_key=False: --share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --persist-mount :persist_mount=True: --no-persist-mount :persist_mount=False: <|object|> <"token_path">',
                    '_help' :   {
                                    'cmd'                   : _('Remove no mount token from share.'),
                                    '--keep-share-key'      : _('Keep share key.'),
                                    '--remove-share-key'    : _('Remove share key.'),
                                    '--share-notify'        : _('Send notification to all online hosts on revoked share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on revoked share permissions.'),
                                    '--persist-mount'       : _('Also remove persisted share mount on hosts.'),
                                    '--no-persist-mount'    : _('Keep persisted share mount on hosts (transient unmount only).'),
                                },
                },

    'remove_root_mount_token'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share remove_root_mount_token [--share-notify] [--no-share-notify] [--persist-mount] [--no-persist-mount] {share} {token}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --persist-mount :persist_mount=True: --no-persist-mount :persist_mount=False: <|object|> <"token_path">',
                    '_help' :   {
                                    'cmd'                   : _('Remove root mount token from share.'),
                                    '--share-notify'        : _('Send notification to all online hosts on revoked share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on revoked share permissions.'),
                                    '--persist-mount'       : _('Also remove persisted share mount on hosts.'),
                                    '--no-persist-mount'    : _('Keep persisted share mount on hosts (transient unmount only).'),
                                },
                },

    'list_auto_remove'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share list_auto_remove {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List the members that are removed at a set time.'),
                                },
                },

    'add_token'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share add_token [--share-notify] [--no-share-notify] [--persist-mount] [--no-persist-mount] [--auto-remove <time>] {share} {token}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --persist-mount :persist_mount=True: --no-persist-mount :persist_mount=False: --auto-remove :"auto_remove": <|object|> <"token_path">',
                    '_help' :   {
                                    'cmd'                   : _('Add token to share.'),
                                    '--share-notify'        : _('Send notification to all online hosts on new share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on new share permissions.'),
                                    '--persist-mount'       : _('Persist new share mount on hosts.'),
                                    '--no-persist-mount'    : _('Do not persist new share mount on hosts.'),
                                    '--auto-remove <time>'  : _('Remove the token again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_token'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share remove_token [--remove-share-key] [--keep-share-key] [--share-notify] [--no-share-notify] [--persist-mount] [--no-persist-mount] {share} {token}'),
                    'cmd'   :   '--keep-share-key :keep_share_key=True: --remove-share-key :keep_share_key=False: --share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --persist-mount :persist_mount=True: --no-persist-mount :persist_mount=False: <|object|> <"token_path">',
                    '_help' :   {
                                    'cmd'                   : _('Remove token from share.'),
                                    '--share-notify'        : _('Send notification to all online hosts on revoked share permissions.'),
                                    '--keep-share-key'      : _('Keep share key.'),
                                    '--remove-share-key'    : _('Remove share key.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on revoked share permissions.'),
                                    '--persist-mount'       : _('Also remove persisted share mount on hosts.'),
                                    '--no-persist-mount'    : _('Keep persisted share mount on hosts (transient unmount only).'),
                                },
                },

    'add_role'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share add_role [--share-notify] [--no-share-notify] [--persist-mount] [--no-persist-mount] [--auto-remove <time>] {share} {role}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --persist-mount :persist_mount=True: --no-persist-mount :persist_mount=False: --auto-remove :"auto_remove": <|object|> <"role_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add role to share.'),
                                    '--share-notify'        : _('Send notification to all online hosts on new share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on new share permissions.'),
                                    '--persist-mount'       : _('Persist new share mount on hosts.'),
                                    '--no-persist-mount'    : _('Do not persist new share mount on hosts.'),
                                    '--auto-remove <time>'  : _('Remove the role again at <time>, e.g. +1D; 0 keeps it.'),
                                },
                },

    'remove_role'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share remove_role [--share-notify] [--no-share-notify] [--persist-mount] [--no-persist-mount] {share} {role}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --persist-mount :persist_mount=True: --no-persist-mount :persist_mount=False: <|object|> <"role_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove role from share.'),
                                    '--share-notify'        : _('Send notification to all online hosts on revoked share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on revoked share permissions.'),
                                    '--persist-mount'       : _('Also remove persisted share mount on hosts.'),
                                    '--no-persist-mount'    : _('Keep persisted share mount on hosts (transient unmount only).'),
                                },
                },

    'add_group'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share add_group [--share-notify] [--no-share-notify] [--persist-mount] [--no-persist-mount] {share} {group}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --persist-mount :persist_mount=True: --no-persist-mount :persist_mount=False: <|object|> <"group_name">',
                    '_help' :   {
                                    'cmd'                   : _('Add (host) group to share.'),
                                    '--share-notify'        : _('Send notification to all online hosts on new share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on new share permissions.'),
                                    '--persist-mount'       : _('Persist new share mount on hosts.'),
                                    '--no-persist-mount'    : _('Do not persist new share mount on hosts.'),
                                },
                },

    'remove_group'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share remove_group [--share-notify] [--no-share-notify] [--persist-mount] [--no-persist-mount] {share} {group}'),
                    'cmd'   :   '--share-notify :share_notifications=True: --no-share-notify :share_notifications=False: --persist-mount :persist_mount=True: --no-persist-mount :persist_mount=False: <|object|> <"group_name">',
                    '_help' :   {
                                    'cmd'                   : _('Remove (host) group from share.'),
                                    '--share-notify'        : _('Send notification to all online hosts on revoked share permissions.'),
                                    '--no-share-notify'     : _('Dont send notification to all online hosts on revoked share permissions.'),
                                    '--persist-mount'       : _('Also remove persisted share mount on hosts.'),
                                    '--no-persist-mount'    : _('Keep persisted share mount on hosts (transient unmount only).'),
                                },
                },

    'list_groups'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share list_groups [--return-type <return_type>] {share}'),
                    'cmd'   :   '--return-type :"return_type": <|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List (host) groups assigned to this share.'),
                                    '--return-type'         : _('Attribute to return.'),
                                },
                },

    'list_pools'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share list_pools [--return-type <return_type>] {share}'),
                    'cmd'   :   '--return-type :"return_type": [|object|]',
                    '_help' :   {
                                    'cmd'                       : _('List assigned pools.'),
                                    '--return-type'             : _('Attribute to return.'),
                                },
                },
    'list_nodes'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share list_nodes [--return-type <return_type>] {share}'),
                    'cmd'   :   '--return-type :"return_type": [|object|]',
                    'ovals' :   {
                                'return_type'   : ['name', 'read_oid', 'full_oid', 'uuid'],
                                },
                    '_help' :   {
                                    'cmd'                       : _('List assigned nodes.'),
                                    '--return-type'             : _('Attribute to return.'),
                                },
                },
    'list_hosts'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share list_hosts [--return-type <return_type>] {share}'),
                    'cmd'   :   '--return-type :"return_type": [|object|]',
                    '_help' :   {
                                    'cmd'                       : _('List assigned hosts.'),
                                    '--return-type'             : _('Attribute to return.'),
                                },
                },
    'list_users'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share list_users [--return-type <type>] {share}'),
                    'cmd'   :   '--return-type :"return_type": [|object|]',
                    '_help' :   {
                                    'cmd'                       : _('List users.'),
                                    '--return-type'             : _('Attribute to return.'),
                                },
                },
    'list_tokens'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share list_tokens [--return-type <type>] [--token-types <hotp,totp>] {share}'),
                    'cmd'   :   '--return-type :"return_type": --token-types :[token_types]: [|object|]',
                    '_help' :   {
                                    'cmd'                       : _('List assigned tokens.'),
                                    '--return-type'             : _('Attribute to return.'),
                                    '--token-types <hotp,totp>' : _('Token types to list.'),
                                },
                },
    'list_roles'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share list_roles {share}'),
                    'cmd'   :   '<|object|>',
                    '_help' :   {
                                    'cmd'                   : _('List assigned roles.'),
                                },
                },
    'list_policies'   : {
                    '_cmd_usage_help' : _('Usage: otpme-share list_policies [--return-type <type>] [--policy-types <type1,type2>] {share}'),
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
    }
